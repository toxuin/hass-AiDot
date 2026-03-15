"""Helper classes for the AiDot integration."""
import asyncio
import json
import socket
import struct
import time
import logging
from datetime import datetime
from typing import Any

from aidot.client import AidotClient
from aidot.aes_utils import aes_encrypt, aes_decrypt
from aidot.const import (
    CONF_AES_KEY,
    CONF_ASCNUMBER,
    CONF_ATTR,
    CONF_ID,
    CONF_ON_OFF,
    CONF_PASSWORD,
    CONF_PAYLOAD,
)
from aidot.device_client import DeviceClient, DeviceStatusData, DeviceInformation
from aidot.exceptions import AidotNotLogin

_LOGGER = logging.getLogger(__name__)

# How often to poll devices that use reconnect mode (seconds)
RECONNECT_POLL_INTERVAL = 30


async def _read_framed(reader, timeout=15):
    """Read a complete AiDot protocol frame.

    The AiDot protocol uses a simple framing format:
      - 2 bytes: magic (0x1EED)
      - 2 bytes: message type
      - 4 bytes: body size (big-endian)
      - N bytes: AES-encrypted body

    Using readexactly() prevents partial-read issues that occur when
    TCP segments are split across multiple packets (common over VPN
    tunnels like Tailscale/WireGuard).
    """
    header = await asyncio.wait_for(reader.readexactly(8), timeout=timeout)
    _, _, bodysize = struct.unpack(">HHI", header)
    body = await asyncio.wait_for(reader.readexactly(bodysize), timeout=timeout)
    return header + body


class PatchedDeviceClient(DeviceClient):
    """Device client with automatic reconnection for non-persistent devices.

    Some AiDot devices (notably the Linkind Smart Plug P2) close the TCP
    connection immediately after responding. The upstream DeviceClient
    assumes a persistent connection with keepalive pings, which causes
    login failures and AES decryption errors on these devices.

    This patched client detects the connection drop and transparently
    reconnects for each operation when needed. Devices that support
    persistent connections continue to work with the original behavior.
    """

    def __init__(self, *args, **kwargs):
        """Initialize the patched client."""
        super().__init__(*args, **kwargs)
        # Fix for 'AttributeError: 'DeviceClient' object has no attribute 'writer''
        self.writer = None
        self.reader = None
        self._manual_ip = False
        self._reconnect_mode = False

    def update_ip_address(self, ip: str, manual: bool = False) -> None:
        """Update the device's IP address, with a lock for manual IPs."""
        if self._manual_ip and not manual:
            _LOGGER.debug(
                "Ignoring discovered IP %s for %s because a manual IP is set.",
                ip,
                self.device_id,
            )
            return
        self._ip_address = ip
        if manual:
            self._manual_ip = True

    async def _connect_and_send(self, action_attr=None, method="getDevAttrReq"):
        """Connect, login, send a command, read response, and disconnect.

        Used as a fallback for devices that don't maintain persistent TCP
        connections. Each call is a complete session: open → login →
        command → response → close.
        """
        if self._ip_address is None:
            return None

        reader = writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self._ip_address, 10000), timeout=10
            )
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            # Login
            login_seq = str(int(time.time() * 1000) + self._login_uuid)[-9:]
            self._login_uuid += 1
            login_msg = {
                "service": "device",
                "method": "loginReq",
                "seq": login_seq,
                "srcAddr": self.user_id,
                "deviceId": self.device_id,
                "payload": {
                    "userId": self.user_id,
                    "password": self.password,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"),
                    "ascNumber": 1,
                },
            }
            writer.write(self.get_send_packet(json.dumps(login_msg).encode(), 1))
            await writer.drain()

            # Read login response using framed read
            data = await _read_framed(reader)
            _, _, bodysize = struct.unpack(">HHI", data[:8])
            login_resp = json.loads(aes_decrypt(data[8 : 8 + bodysize], self.aes_key))
            self.ascNumber = login_resp[CONF_PAYLOAD][CONF_ASCNUMBER] + 1

            # Send the requested action
            self.seq_num += 1
            seq = "ha93" + str(self.seq_num).zfill(5)
            attr = action_attr if action_attr is not None else {}

            action = {
                "method": method,
                "service": "device",
                "clientId": "ha-" + self.user_id,
                "srcAddr": "0." + self.user_id,
                "seq": seq,
                "payload": {
                    "devId": self.device_id,
                    "parentId": self.device_id,
                    "userId": self.user_id,
                    "password": self.password,
                    "attr": attr,
                    "channel": "tcp",
                    "ascNumber": self.ascNumber,
                },
                "tst": int(time.time() * 1000),
                "deviceId": self.device_id,
            }
            writer.write(self.get_send_packet(json.dumps(action).encode(), 1))
            await writer.drain()

            # Read action response
            data2 = await _read_framed(reader)
            _, _, bs2 = struct.unpack(">HHI", data2[:8])
            resp = json.loads(aes_decrypt(data2[8 : 8 + bs2], self.aes_key))

            self.status.online = True
            self._connect_and_login = True
            return resp

        except Exception as e:
            _LOGGER.error("%s reconnect error: %s", self.device_id, e)
            self.status.online = False
            return None
        finally:
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def connect(self, ip_address) -> None:
        """Connect and login. Detects non-persistent devices automatically."""
        self.reader = self.writer = None
        self._connecting = True
        try:
            self.reader, self.writer = await asyncio.open_connection(
                ip_address, 10000
            )
            sock: socket.socket = self.writer.get_extra_info("socket")
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.seq_num = 1
            await self._login_framed()
            self._connect_and_login = True

            # Probe if the connection stays alive after getDevAttrReq.
            # Some devices (e.g. Linkind plugs) close the socket immediately.
            try:
                probe = await asyncio.wait_for(
                    self.reader.readexactly(1), timeout=2
                )
                # Got data — connection is alive, put byte back isn't
                # possible with asyncio, so we accept we lost one byte.
                # This path means the device supports persistent connections.
                _LOGGER.debug(
                    "%s supports persistent connections", self.device_id
                )
            except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                # Timeout = persistent (good), IncompleteRead = EOF = dropped
                pass

            if self.reader.at_eof():
                _LOGGER.info(
                    "%s dropped connection after login — switching to "
                    "reconnect mode",
                    self.device_id,
                )
                self._reconnect_mode = True
                self._connect_and_login = True
                self.status.online = True

        except Exception as e:
            _LOGGER.error("%s connect error: %s", self.device_id, e)
            self._connect_and_login = False
        finally:
            self._connecting = False

    async def _login_framed(self) -> None:
        """Login using proper framed reads to avoid partial-read issues."""
        login_seq = str(int(time.time() * 1000) + self._login_uuid)[-9:]
        self._login_uuid += 1
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")
        message = {
            "service": "device",
            "method": "loginReq",
            "seq": login_seq,
            "srcAddr": self.user_id,
            "deviceId": self.device_id,
            "payload": {
                "userId": self.user_id,
                "password": self.password,
                "timestamp": timestamp,
                "ascNumber": 1,
            },
        }
        self.writer.write(self.get_send_packet(json.dumps(message).encode(), 1))
        await self.writer.drain()

        data = await _read_framed(self.reader)
        _, _, bodysize = struct.unpack(">HHI", data[:8])
        decrypted = aes_decrypt(data[8 : 8 + bodysize], self.aes_key)
        json_data = json.loads(decrypted)

        self.ascNumber = json_data[CONF_PAYLOAD][CONF_ASCNUMBER]
        self.ascNumber += 1
        self.status.online = True

        # Request current device attributes
        await self.send_action({}, "getDevAttrReq")

        # Read the attribute response
        try:
            data2 = await _read_framed(self.reader, timeout=5)
            _, _, bs2 = struct.unpack(">HHI", data2[:8])
            resp = json.loads(aes_decrypt(data2[8 : 8 + bs2], self.aes_key))
            payload = resp.get(CONF_PAYLOAD)
            if payload:
                self.status.update(payload.get(CONF_ATTR))
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            # Device may have closed connection — that's OK, we'll detect
            # it in connect() and switch to reconnect mode.
            pass

    async def read_status(self) -> DeviceStatusData:
        """Read device status, using reconnect mode if needed."""
        if self._reconnect_mode:
            resp = await self._connect_and_send(method="getDevAttrReq")
            if resp is None:
                await asyncio.sleep(RECONNECT_POLL_INTERVAL)
                return self.status
            payload = resp.get(CONF_PAYLOAD)
            if payload:
                self.ascNumber = payload.get(CONF_ASCNUMBER, self.ascNumber)
                self.status.update(payload.get(CONF_ATTR))
            await asyncio.sleep(RECONNECT_POLL_INTERVAL)
            return self.status

        # Persistent connection path — original behavior with framed reads
        if self._connect_and_login is False:
            await asyncio.sleep(2)
            raise AidotNotLogin
        try:
            data = await _read_framed(self.reader)
        except (BrokenPipeError, ConnectionResetError) as e:
            _LOGGER.error("%s read status error: %s", self.device_id, e)
            await self.reset()
            self.status.online = False
            return self.status
        except asyncio.IncompleteReadError:
            # Connection dropped — switch to reconnect mode
            _LOGGER.info(
                "%s connection dropped during read — switching to "
                "reconnect mode",
                self.device_id,
            )
            self._reconnect_mode = True
            return await self.read_status()
        except Exception as e:
            _LOGGER.error("%s read status error: %s", self.device_id, e)
            await self.reset()
            self.status.online = False
            return self.status

        try:
            _, _, bodysize = struct.unpack(">HHI", data[:8])
            decrypted = aes_decrypt(data[8 : 8 + bodysize], self.aes_key)
            json_data = json.loads(decrypted)
        except Exception as e:
            _LOGGER.error("%s decrypt/parse error: %s", self.device_id, e)
            return self.status

        if json_data.get("service") == "test":
            self.ping_count = 0
            return await self.read_status()

        payload = json_data.get(CONF_PAYLOAD)
        if payload is not None:
            self.ascNumber = payload.get(CONF_ASCNUMBER)
            self.status.update(payload.get(CONF_ATTR))
        return self.status

    async def async_turn_on(self, **kwargs) -> None:
        """Turn the device on."""
        if self._reconnect_mode:
            resp = await self._connect_and_send({CONF_ON_OFF: 1}, "setDevAttrReq")
            if resp:
                self.status.on = True
        else:
            await self.send_dev_attr({CONF_ON_OFF: 1})

    async def async_turn_off(self, **kwargs) -> None:
        """Turn the device off."""
        if self._reconnect_mode:
            resp = await self._connect_and_send({CONF_ON_OFF: 0}, "setDevAttrReq")
            if resp:
                self.status.on = False
        else:
            await self.send_dev_attr({CONF_ON_OFF: 0})

    async def ping_task(self) -> None:
        """Ping task — disabled for reconnect-mode devices."""
        if self._reconnect_mode:
            return
        await super().ping_task()

    async def reset(self) -> None:
        """Reset connection state."""
        try:
            if self.writer:
                self.writer.close()
                await self.writer.wait_closed()
        except Exception:
            pass
        self._connect_and_login = False
        self.status.online = False
        self.ping_count = 0


class PatchedAidotClient(AidotClient):
    """A wrapper for the AidotClient that uses our patched device client."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._device_clients: dict[str, PatchedDeviceClient] = {}
        # Fix for 'AttributeError: ... _token_fresh_cb'
        self._token_fresh_cb = None

    def get_device_client(self, device: dict[str, Any]) -> PatchedDeviceClient:
        """Get or create a patched device client."""
        device_id = device.get(CONF_ID)
        device_client: PatchedDeviceClient = self._device_clients.get(device_id)
        if device_client is None:
            device_client = PatchedDeviceClient(device, self.login_info)
            self._device_clients[device_id] = device_client
            asyncio.get_running_loop().create_task(device_client.ping_task())
        if self._discover is not None:
            ip = self._discover.discovered_device.get(device_id)
            if ip is not None:
                device_client.update_ip_address(ip)

        return device_client

import os
import tempfile
import unittest
from unittest.mock import patch
from face_device_settings import FaceDeviceSettingsStore
from local_secrets import SecretStoreUnavailable


class TestFaceDeviceSettings(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.json_path = os.path.join(self.temp_dir.name, "face_devices.json")
        self.store = FaceDeviceSettingsStore(self.json_path)
        self.dev_id = "DEV-SYNTHETIC-01"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_save_and_get_device(self):
        dev = self.store.save_device(
            device_id=self.dev_id,
            name="Trạm Mặt Thử Nghệ",
            ip="192.168.55.11",
            tcp_port=4370,
            push_port=18081,
            communication_key="secret123",
        )
        self.assertEqual(dev["deviceId"], self.dev_id)
        self.assertEqual(dev["name"], "Trạm Mặt Thử Nghệ")
        self.assertEqual(dev["ip"], "192.168.55.11")
        self.assertEqual(dev["tcpPort"], 4370)
        self.assertEqual(dev["pushPort"], 18081)
        self.assertTrue(dev["hasCommunicationKey"])
        self.assertNotIn("communicationKey", dev)

    def test_list_devices_returns_redacted_configs(self):
        self.store.save_device("DEV-SYNTHETIC-01", "Trạm 1", "192.168.55.11", 4370, 18081, "key1")
        self.store.save_device("DEV-SYNTHETIC-02", "Trạm 2", "192.168.55.12", 4370, 18081, "key2")

        devices = self.store.list_devices()
        self.assertEqual(len(devices), 2)
        for dev in devices:
            self.assertIn("deviceId", dev)
            self.assertIn("hasCommunicationKey", dev)
            self.assertNotIn("communicationKey", dev)

    def test_invalid_ip_raises_value_error(self):
        with self.assertRaises(ValueError):
            self.store.save_device(self.dev_id, "Trạm", "invalid.ip", 4370, 18081)

    def test_invalid_port_raises_value_error(self):
        with self.assertRaises(ValueError):
            self.store.save_device(self.dev_id, "Trạm", "192.168.55.11", 99999, 18081)

    def test_non_windows_never_falls_back_to_reversible_secret_storage(self):
        with patch("face_device_settings.DpapiSecretStore", side_effect=SecretStoreUnavailable("DPAPI unavailable")):
            with self.assertRaises(SecretStoreUnavailable):
                self.store.save_device(self.dev_id, "Trạm", "192.168.55.11", 4370, 18081, "synthetic-key")


if __name__ == "__main__":
    unittest.main()

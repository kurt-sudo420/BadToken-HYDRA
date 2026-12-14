"""Installer tests use a fake registry and never touch browser settings."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from badtoken.browser import native_setup as setup


class NativeSetupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "native" / (setup.HOST_NAME + ".json")
        self.config = setup.host_manifest("a" * 32, Path(__file__).resolve())

    def test_only_one_valid_browser_id_is_registered(self):
        self.assertEqual(self.config["allowed_origins"], ["chrome-extension://" + "a" * 32 + "/"])
        for value in ("*", "", "a" * 31, "z" * 32, "a" * 32 + "/"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                setup.host_manifest(value, Path(__file__).resolve())

    def test_other_installation_is_not_replaced(self):
        with patch.object(setup, "_registered", return_value="different.json"), \
                patch.object(setup, "_register") as write, self.assertRaises(ValueError):
            setup.install(self.manifest, self.config)
        self.assertFalse(self.manifest.exists())
        write.assert_not_called()

    def test_registration_failure_rolls_back_manifest_and_only_new_keys(self):
        first, second = setup.KEYS
        self.manifest.parent.mkdir()
        saved = json.dumps({"original": True}).encode()
        self.manifest.write_bytes(saved)
        with (patch.object(setup, "_registered", side_effect=[None, str(self.manifest)]),
              patch.object(setup, "_register", side_effect=[None, PermissionError()]),
              patch.object(setup, "_remove") as remove, self.assertRaises(PermissionError)):
            setup.install(self.manifest, self.config)
        remove.assert_called_once_with(first, self.manifest)
        self.assertNotEqual(first, second)
        self.assertEqual(self.manifest.read_bytes(), saved)

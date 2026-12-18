import hashlib
import ssl
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import server
import verify


class TestProfile(unittest.TestCase):
    def test_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            credentials = server.credentials(state)
            self.assertEqual(credentials, server.credentials(state))
            config = server.server(credentials)
            uri = server.profile(credentials, "192.0.2.1", 443)
            client = verify.parse(uri)
            self.assertNotIn(credentials["key"], uri)
            inbound = config["inbounds"][0]
            outbound = client["outbounds"][0]
            target = outbound["settings"]
            self.assertEqual(target["address"], "192.0.2.1")
            self.assertEqual(target["port"], 443)
            stream = outbound["streamSettings"]
            self.assertEqual(inbound["settings"]["clients"][0]["auth"], stream["hysteriaSettings"]["auth"])
            tls = inbound["streamSettings"]["tlsSettings"]
            cert = "\n".join(tls["certificates"][0]["certificate"])
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
            self.assertEqual(pin, stream["tlsSettings"]["pinnedPeerCertSha256"])
            for obj in (config, client):
                subprocess.run(["./xray", "run", "-test", "-c", "stdin:"],
                               input=json.dumps(obj), text=True, check=True,
                               stdout=subprocess.DEVNULL)
            with self.assertRaises(SystemExit):
                verify.parse(uri.replace("pinSHA256", "removed"))

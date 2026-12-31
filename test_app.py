import io, os, tempfile, unittest

os.environ["APP_DATA"] = tempfile.mkdtemp()
import app as d

PW = "Passw0rd!123"


class VaultTest(unittest.TestCase):
    def user(self, name):
        c = d.app.test_client()
        c.post("/api/register", json={"username": name, "password": PW})
        r = c.post("/api/login", json={"username": name, "password": PW})
        return c, {"X-CSRF": r.json["csrf"]}

    def upload(self, c, h, name, data):
        return c.post("/api/upload", data={"file": (io.BytesIO(data), name)}, headers=h)

    def test_controls(self):
        a, h = self.user("owner")
        self.assertEqual(self.upload(a, {}, "test.txt", b"demo").status_code, 403)
        self.assertEqual(self.upload(a, h, "bad.txt", bytes([255])).status_code, 400)
        fid = self.upload(a, h, "test.txt", b"demo").json["id"]
        for mode in ["revoke", "expire", "lock"]:
            token = a.post("/api/share", headers=h, json=dict(id=fid, password=PW, hours=1, uses=2)).json["token"]
            guest = d.app.test_client()
            if mode == "revoke":
                self.assertEqual(a.post("/api/revoke", headers=h, json=dict(id=fid)).status_code, 200)
            elif mode == "expire":
                with d.tx() as c:
                    c.execute("UPDATE shares SET expires=0 WHERE file=?", (fid,))
            else:
                for _ in range(5):
                    guest.post("/api/open-share", json=dict(token=token, password="wrong"))
            self.assertEqual(guest.post("/api/open-share", json=dict(token=token, password=PW)).status_code, 403)
        self.assertEqual(a.get("/api/me").json["files"][0]["links"], 0)

    def test_vault(self):
        a, ha = self.user("asha")
        b, hb = self.user("bala")
        self.assertEqual(self.upload(a, ha, "fake.pdf", b"not a pdf").status_code, 400)
        self.assertEqual(self.upload(a, ha, "run.exe", b"MZ").status_code, 400)
        fid = self.upload(a, ha, "notes.txt", b"top secret").json["id"]
        with d.tx() as c:
            self.assertNotIn(b"top secret", c.execute("SELECT data FROM files WHERE name='notes.txt'").fetchone()[0])
        self.assertEqual(a.get(f"/api/files/{fid}").data, b"top secret")
        self.assertEqual(b.get(f"/api/files/{fid}").status_code, 404)
        self.assertEqual(b.post("/api/delete", json={"id": fid}, headers=hb).status_code, 404)

        req = {"id": fid, "password": "linkpass1", "hours": 1, "uses": 1}
        token = a.post("/api/share", json=req, headers=ha).json["token"]
        anon = d.app.test_client()
        good = {"token": token, "password": "linkpass1"}
        self.assertEqual(anon.post("/api/open-share", json=dict(good, password="nope")).status_code, 403)
        self.assertEqual(anon.post("/api/open-share", json=good).data, b"top secret")
        self.assertEqual(anon.post("/api/open-share", json=good).status_code, 403)  # used up

        with d.tx() as c:  # tamper with the stored ciphertext
            blob = c.execute("SELECT data FROM files WHERE name='notes.txt'").fetchone()[0]
            c.execute("UPDATE files SET data=? WHERE name='notes.txt'", (blob[:-1] + bytes([blob[-1] ^ 1]),))
        self.assertEqual(a.get(f"/api/files/{fid}").status_code, 500)


if __name__ == "__main__":
    unittest.main()

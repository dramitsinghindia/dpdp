from conftest import consent_body


def test_console_list_endpoints(seeded):
    api = seeded
    notices = api.get("/v1/notices").json()
    assert notices[0]["notice_code"] == "web_signup" and notices[0]["status"] == "published"
    assert notices[0]["locales"] == 23 and "sha256:" + notices[0]["content_hash"] == api.content_hash

    api.post("/v1/consent", json=consent_body(api, ref="cust_ui"))
    hold = api.post("/v1/legal-holds", json={"reference": "LH-7", "reason": "audit", "principal_ref": "cust_ui"}).json()
    r = api.post("/v1/erasure/cascade", json={"principal_ref": "cust_ui", "scope": {"purposes": ["marketing_email"], "include_processors": False}})
    assert r.status_code == 202, r.text
    holds = api.get("/v1/legal-holds").json()
    assert [h["reference"] for h in holds] == ["LH-7"]
    assert api.get("/v1/legal-holds", params={"active": "false"}).json() == []
    cascades = api.get("/v1/erasure/cascades").json()
    assert cascades[0]["status"] == "on_hold" and cascades[0]["total"] >= 1
    api.post(f"/v1/legal-holds/{hold['hold_id']}/release")
    assert api.get("/v1/erasure/cascades", params={"status": "running"}).json()[0]["cascade_id"] == r.json()["cascade_id"]


def test_ui_served_with_spa_fallback(client, monkeypatch):
    cfg = client.get("/v1/public/ui-config").json()
    assert cfg["oidc"] is None
    monkeypatch.setenv("DPDP_UI_OIDC_ISSUER", "https://idp.example/realms/x/")
    monkeypatch.setenv("DPDP_UI_OIDC_CLIENT_ID", "dpdp-console")
    assert client.get("/v1/public/ui-config").json()["oidc"]["issuer"] == "https://idp.example/realms/x"
    page = client.get("/ui/console/requests")
    assert page.status_code == 200 and '<div id="root">' in page.text
    asset = page.text.split('src="/ui/')[1].split('"')[0]
    a = client.get(f"/ui/{asset}")
    assert a.status_code == 200 and "immutable" in a.headers["cache-control"]
    t = client.get("/ui/..%2f..%2f..%2fetc%2fpasswd")
    assert "root:x:" not in t.text  # traversal never leaves the UI folder
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui/console"

"""The web dashboard is served as static files next to the API."""


async def test_root_redirects_to_dashboard(client):
    r = await client.get("/", follow_redirects=False)
    assert r.status_code == 307
    assert r.headers["location"] == "/app/"


async def test_dashboard_assets_served(client):
    r = await client.get("/app/")
    assert r.status_code == 200
    assert "app.js" in r.text
    js = await client.get("/app/app.js")
    assert js.status_code == 200
    assert "X-API-Key" in js.text
    assert 'id: "identity"' in js.text
    assert "pageIdentity" in js.text
    assert (await client.get("/app/app.css")).status_code == 200

def test_health(agent):
    r = agent.public("GET", "/health")
    assert r.status == 200
    assert r.json == {"ok": True, "version": "3", "claimed": True}


def test_stats(agent):
    r = agent.get("/stats")
    assert r.status == 200, r

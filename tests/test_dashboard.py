import json
import threading
import urllib.error
import urllib.request

import pytest

from kev_triage import webapp
from kev_triage.dashboard import APP, ACTIONS


@pytest.fixture
def web(tmp_path):
    s = webapp.build(APP, ACTIONS)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{s.server_port}"
    page = urllib.request.urlopen(url).read().decode()
    token = page.split('"token": "')[1].split('"')[0]

    def post(action, body, token=token, **headers):
        r = urllib.request.Request(f"{url}/api/{action}", json.dumps(body).encode(), {"X-Token": token, **headers})
        return json.load(urllib.request.urlopen(r))
    yield post
    s.shutdown()
    s.server_close()


def test_only_the_own_page_gets_an_answer(web):
    tab = APP["tabs"][0]["id"]
    for kw in ({"token": "wrong"}, {"Host": "evil.example"}):
        with pytest.raises(urllib.error.HTTPError) as e:
            web(tab, {}, **kw)
        assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError):
        web("nothing", {})


def test_empty_forms_say_what_is_missing(web):
    for tab in APP["tabs"]:
        r = web(tab["id"], {})
        assert r.get("error") or r["verdict"]
        assert "Traceback" not in json.dumps(r) and "Error:" not in r.get("error", "")


def test_uploads_stay_in_their_folder():
    with webapp.uploads([{"name": "../../a/b.txt", "data": "aGk="}, {"name": "b.txt", "data": ""}]) as f:
        assert [p.name for p in f] == ["b.txt", "b.txt"] and f[0].read_text() == "hi" and f[0] != f[1]
        where = f[0]
    assert not where.exists()


@pytest.fixture(autouse=True)
def lists(monkeypatch):
    from kev_triage import dashboard
    from kev_triage.feeds import Feeds
    kev = {"CVE-2021-44228": {"vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}}
    monkeypatch.setattr(dashboard, "load", lambda cves: Feeds(kev, "2026.12.22", {"CVE-2021-44228": 0.999, "CVE-2023-38545": 0.78}))


def test_example(web):
    r = web("plan", {"example": True})
    assert r["verdict"]["title"] == "1 to fix now" and "web-01: update log4j-core to 2.17.1" == r["groups"][0]["items"][0]["title"]
    assert r["downloads"][0]["text"].startswith("<!doctype html>")


def test_mistakes(web):
    r = web("plan", {"assets": "web,outside,", "files": []})["error"]
    assert "Your systems, line 2" in r and "/tmp" not in r


def test_look_up(web):
    r = web("cve", {"text": "news about cve-2021-44228 and CVE-2023-38545"})
    assert [i["word"] for i in r["groups"][0]["items"]] == ["Attacked", "Likely"]

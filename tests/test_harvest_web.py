from icepick import harvest


def test_usernames_from_text_derives_variants_and_dedups():
    text = ("Contact jon.snow@north.local or SANSA.STARK@north.local. "
            "Support: helpdesk+tickets@north.local; dup jon.snow@north.local again. "
            "Not an email: foo at bar dot com.")
    out = harvest.usernames_from_text(text)
    # first.last keeps both the dotted form and the flast form; order preserved
    assert out[:3] == ["jon.snow", "jsnow", "sansa.stark"]
    assert "helpdesk" in out                    # +tag stripped, no flast (single token)
    assert out.count("jon.snow") == 1           # deduped
    assert all(u == u.lower() for u in out)


def test_usernames_from_text_empty():
    assert harvest.usernames_from_text("") == []
    assert harvest.usernames_from_text("no addresses here") == []


def test_harvest_web_merges_pages_dedups_and_caps(monkeypatch):
    pages = {
        "http://a/": "mail a.one@x.io and b.two@x.io",
        "http://b/": "a.one@x.io again, plus c.three@x.io",
    }
    monkeypatch.setattr(harvest, "_get", lambda url, timeout: pages.get(url, ""))
    out = harvest.harvest_web(["http://a/", "http://b/"])
    # a.one appears on both pages but only once; both flast + dotted present
    assert out.count("a.one") == 1
    assert "a.one" in out and "aone" in out and "c.three" in out
    assert harvest.harvest_web(["http://a/"], cap=2) == ["a.one", "aone"]

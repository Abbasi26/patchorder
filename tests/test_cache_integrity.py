import json

import pytest

from patchorder.cache import Cache


@pytest.mark.parametrize("invalid", [[], None, {"fetched_at": "bad"}, {"fetched_at": True}])
def test_bad_cache_schema_is_a_miss(tmp_path, invalid):
    cache = Cache(tmp_path)
    url = "https://example.test/data"
    cache.put(url, {}, now=100)
    assert cache.get(url, 20, now=99) == {}
    assert cache.get(url, 20, now=105) == {}
    next(tmp_path.glob("*.json")).write_text(json.dumps(invalid), encoding="utf-8")
    assert cache.get(url, 20, now=105) is None

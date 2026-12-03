from b0la_hunt3r.models import Exchange, OwnedObject
from b0la_hunt3r.ownership import OwnershipMap, extract_object_ids

UUID = "3fa85f64-5717-4562-b3fc-2c963f66afa6"


def _exchange(label="alice", method="GET", url="http://127.0.0.1:8888/x",
              request_body="", response_body="", status=200):
    return Exchange(
        identity_label=label,
        method=method,
        url=url,
        status=status,
        request_body=request_body,
        response_body=response_body,
    )


def test_extract_ids_from_path_segments():
    exchange = _exchange(url=f"http://127.0.0.1:8888/identity/api/v2/vehicle/{UUID}")
    assert extract_object_ids(exchange) == [UUID]
    exchange = _exchange(url="http://127.0.0.1:8888/workshop/api/shop/orders/42")
    assert extract_object_ids(exchange) == ["42"]


def test_extract_ignores_non_id_path_segments():
    exchange = _exchange(url="http://127.0.0.1:3000/rest/products/search")
    assert extract_object_ids(exchange) == []


def test_extract_ids_from_json_bodies():
    exchange = _exchange(
        request_body='{"vehicle_id": "veh-1", "note": "hi"}',
        response_body='{"id": 7, "owner": {"user_id": "u-9"}, "items": [{"order_id": 11}]}',
    )
    assert extract_object_ids(exchange) == ["veh-1", "7", "u-9", "11"]


def test_extract_uuid_values_and_dedupes_in_first_seen_order():
    exchange = _exchange(
        url=f"http://127.0.0.1:8888/api/{UUID}",
        response_body=f'{{"id": "{UUID}", "ref": "{UUID}"}}',
    )
    assert extract_object_ids(exchange) == [UUID]


def test_extract_ignores_non_json_bodies():
    exchange = _exchange(request_body="not json at all", response_body="<html>404</html>")
    assert extract_object_ids(exchange) == []


def test_observe_learns_objects_for_the_recording_identity():
    omap = OwnershipMap()
    learned = omap.observe(_exchange(url="http://127.0.0.1:8888/workshop/api/shop/orders/42"))
    assert [o.object_id for o in learned] == ["42"]
    assert learned[0].owner_label == "alice"
    assert learned[0].source_endpoint == "GET http://127.0.0.1:8888/workshop/api/shop/orders/42"
    assert omap.owner_of("42") == "alice"
    assert omap.owner_of("unknown") is None


def test_observe_returns_only_newly_learned():
    omap = OwnershipMap()
    exchange = _exchange(url="http://127.0.0.1:8888/api/orders/42")
    assert len(omap.observe(exchange)) == 1
    assert omap.observe(exchange) == []


def test_conflict_keeps_first_owner_and_is_visible():
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:8888/api/orders/42"))
    learned = omap.observe(_exchange(label="bob", url="http://127.0.0.1:8888/api/orders/42"))
    assert learned == []
    assert omap.owner_of("42") == "alice"
    assert omap.conflicts() == [("42", "alice", "bob")]


def test_register_seeds_canary_object_and_conflicts():
    omap = OwnershipMap()
    canary = OwnedObject(
        object_id="note-1",
        owner_label="alice",
        source_endpoint="POST http://127.0.0.1:3000/api/notes",
        canary_marker="CANARY-XYZ",
    )
    omap.register(canary)
    assert omap.owner_of("note-1") == "alice"
    assert omap.all_objects() == [canary]

    omap.register(OwnedObject(object_id="note-1", owner_label="bob",
                              source_endpoint="POST http://127.0.0.1:3000/api/notes"))
    assert omap.owner_of("note-1") == "alice"
    assert omap.conflicts() == [("note-1", "alice", "bob")]


def test_objects_owned_by_and_all_objects_first_seen_order():
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:8888/api/orders/2"))
    omap.observe(_exchange(label="bob", url="http://127.0.0.1:8888/api/orders/1"))
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:8888/api/orders/3"))
    assert [o.object_id for o in omap.all_objects()] == ["2", "1", "3"]
    assert [o.object_id for o in omap.objects_owned_by("alice")] == ["2", "3"]
    assert [o.object_id for o in omap.objects_owned_by("bob")] == ["1"]
    assert omap.objects_owned_by("carol") == []

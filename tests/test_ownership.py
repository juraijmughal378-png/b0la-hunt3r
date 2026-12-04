from b0la_hunt3r.models import Exchange, OwnedObject
from b0la_hunt3r.ownership import (
    OwnershipMap,
    extract_object_ids,
    extract_object_refs,
)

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


def test_same_bare_id_in_different_families_is_stored_per_family():
    """Juice Shop reuses numeric IDs across tables: alice's address 7
    and bob's basket 7 are different objects and both must be stored,
    each resolvable within its own endpoint family."""
    omap = OwnershipMap()
    omap.register(OwnedObject(
        object_id="7", owner_label="alice",
        source_endpoint="GET http://127.0.0.1:3000/api/Addresss/7",
        canary_marker="CANARY-A",
    ))
    learned = omap.observe(
        _exchange(label="bob", url="http://127.0.0.1:3000/rest/basket/7")
    )
    assert [o.object_id for o in learned] == ["7"]
    assert omap.owner_of_at("7", "GET http://127.0.0.1:3000/api/Addresss/7") == "alice"
    assert omap.owner_of_at("7", "GET http://127.0.0.1:3000/rest/basket/7") == "bob"
    assert omap.owner_of_at("7", "GET http://127.0.0.1:3000/api/Cards") is None
    # Cross-collection reuse is NOT a conflict: each (family, ID)
    # attribution is sound. But the bare ID is ambiguous, and that is
    # reported separately so the Oracle will not use "7" as bare
    # evidence.
    assert omap.conflicts() == []
    assert omap.ambiguous_ids() == {
        "7": [("api/Addresss/{id}", "alice"), ("rest/basket/{id}", "bob")]
    }
    assert len(omap.all_objects()) == 2


def test_same_owner_same_bare_id_two_families_no_conflict():
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:3000/api/Addresss/7"))
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:3000/api/Cards/7"))
    assert omap.conflicts() == []
    assert len(omap.all_objects()) == 2
    assert omap.owner_of("7") == "alice"


def test_cross_collection_reuse_via_observe_is_not_a_conflict():
    """Small integer IDs recur across unrelated tables (crAPI reuses
    0-8 across identity/workshop/community). The same bare ID observed
    under two identities in *different* collections resolves per
    endpoint and is reported as ambiguous, not as a conflict."""
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice",
                           url="http://127.0.0.1:8888/workshop/api/shop/orders/5"))
    learned = omap.observe(_exchange(label="bob",
                                     url="http://127.0.0.1:8888/identity/api/v2/vehicle/5"))
    assert [o.object_id for o in learned] == ["5"]
    assert omap.owner_of_at(
        "5", "GET http://127.0.0.1:8888/workshop/api/shop/orders/5") == "alice"
    assert omap.owner_of_at(
        "5", "GET http://127.0.0.1:8888/identity/api/v2/vehicle/5") == "bob"
    assert omap.conflicts() == []
    assert omap.ambiguous_ids() == {
        "5": [
            ("workshop/api/shop/orders/{id}", "alice"),
            ("identity/api/v2/vehicle/{id}", "bob"),
        ]
    }


def test_true_conflict_is_not_reported_as_ambiguous():
    """A same-family double claim is a true conflict; the rejected
    claim is never stored, so the ID has exactly one stored owner and
    must not appear in ambiguous_ids()."""
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:8888/api/orders/42"))
    omap.observe(_exchange(label="bob", url="http://127.0.0.1:8888/api/orders/42"))
    assert omap.conflicts() == [("42", "alice", "bob")]
    assert omap.ambiguous_ids() == {}
    assert omap.owner_of_at("42", "GET http://127.0.0.1:8888/api/orders/42") == "alice"


def test_ambiguous_ids_excludes_single_owner_multi_family():
    """One identity owning the same bare ID in several families is
    unambiguous — owner_of works — so it is neither a conflict nor an
    ambiguous ID."""
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:3000/api/Addresss/7"))
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:3000/api/Cards/7"))
    assert omap.conflicts() == []
    assert omap.ambiguous_ids() == {}
    assert omap.owner_of("7") == "alice"


def test_ambiguous_ids_lists_every_family_pair_in_first_seen_order():
    omap = OwnershipMap()
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:8888/a/things/9"))
    omap.observe(_exchange(label="bob", url="http://127.0.0.1:8888/b/things/9"))
    omap.observe(_exchange(label="alice", url="http://127.0.0.1:8888/c/things/9"))
    assert omap.ambiguous_ids() == {
        "9": [
            ("a/things/{id}", "alice"),
            ("b/things/{id}", "bob"),
            ("c/things/{id}", "alice"),
        ]
    }
    assert omap.conflicts() == []


def test_extract_object_refs_assigns_families():
    """Path IDs carry the endpoint family; body IDs carry the endpoint
    family plus the JSON field path they were found at."""
    exchange = _exchange(
        url="http://127.0.0.1:8888/workshop/api/shop/orders/42",
        response_body='{"id": 42, "owner": {"user_id": "u-9"}}',
    )
    refs = [(r.object_id, r.family) for r in extract_object_refs(exchange)]
    assert refs == [
        ("42", "workshop/api/shop/orders/{id}"),
        ("42", "workshop/api/shop/orders/{id}#id"),
        ("u-9", "workshop/api/shop/orders/{id}#owner.user_id"),
    ]
    # The bare-ID view is unchanged.
    assert extract_object_ids(exchange) == ["42", "u-9"]


def test_body_ids_in_different_fields_do_not_collide():
    """The lab-map problem: one list response nests several kinds of
    sub-object IDs. alice's `things.id` 2 and bob's
    `things.mechanic_id` 2 are different objects; under route-only
    families they collided in one family and read as a conflict."""
    omap = OwnershipMap()
    omap.observe(_exchange(
        label="alice", url="http://127.0.0.1:8888/api/things",
        response_body='{"things": [{"id": 2, "name": "a"}]}',
    ))
    learned = omap.observe(_exchange(
        label="bob", url="http://127.0.0.1:8888/api/things",
        response_body='{"things": [{"mechanic_id": 2}]}',
    ))
    assert [o.object_id for o in learned] == ["2"]
    assert omap.conflicts() == []
    assert omap.ambiguous_ids() == {
        "2": [
            ("api/things#things.id", "alice"),
            ("api/things#things.mechanic_id", "bob"),
        ]
    }
    assert len(omap.all_objects()) == 2


def test_nested_ids_in_different_field_paths_do_not_collide():
    omap = OwnershipMap()
    omap.observe(_exchange(
        label="alice", url="http://127.0.0.1:8888/api/rigs",
        response_body='{"vehicle": {"id": 3}}',
    ))
    omap.observe(_exchange(
        label="bob", url="http://127.0.0.1:8888/api/rigs",
        response_body='{"trailer": {"id": 3}}',
    ))
    assert omap.conflicts() == []
    assert omap.ambiguous_ids() == {
        "3": [
            ("api/rigs#vehicle.id", "alice"),
            ("api/rigs#trailer.id", "bob"),
        ]
    }


def test_same_field_same_id_still_conflicts():
    """Per-field families separate *kinds*, they do not mask a real
    double claim: the same field path, same ID, two identities is
    still a true conflict."""
    omap = OwnershipMap()
    omap.observe(_exchange(
        label="alice", url="http://127.0.0.1:8888/api/things",
        response_body='{"things": [{"id": 2, "name": "a"}]}',
    ))
    omap.observe(_exchange(
        label="bob", url="http://127.0.0.1:8888/api/things",
        response_body='{"things": [{"id": 2, "name": "b"}]}',
    ))
    assert omap.conflicts() == [("2", "alice", "bob")]


def test_shared_object_marked_on_identical_get_fetches():
    """A public post both identities legitimately read: the conflict
    is still recorded (first owner wins), but the object is marked
    shared so evidence logic can exclude it."""
    omap = OwnershipMap()
    body = '{"id": 5, "title": "hello"}'
    url = "http://127.0.0.1:8888/community/posts/5"
    omap.observe(_exchange(label="alice", url=url, response_body=body))
    omap.observe(_exchange(label="bob", url=url, response_body=body))
    assert omap.conflicts() == [("5", "alice", "bob")]
    assert omap.is_shared("5") is True
    assert omap.is_shared("5", f"GET {url}") is True
    assert {o.object_id for o in omap.shared_objects()} == {"5"}
    # An unrelated endpoint does not see the sharing.
    assert omap.is_shared(
        "5", "GET http://127.0.0.1:8888/api/orders/5") is False
    assert omap.is_shared("unknown") is False


def test_not_shared_when_get_bodies_differ():
    """Same route, same ID, but each identity received different
    content — a per-user representation, not public content."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/community/posts/5"
    omap.observe(_exchange(
        label="alice", url=url, response_body='{"id": 5, "title": "hello"}'))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"id": 5, "title": "hello", "mine": true}'))
    assert omap.is_shared("5") is False
    assert omap.shared_objects() == []


def test_not_shared_for_same_identity_posts_or_errors():
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/community/posts/5"
    body = '{"id": 5, "title": "hello"}'
    # One identity fetching twice is not sharing.
    omap.observe(_exchange(label="alice", url=url, response_body=body))
    omap.observe(_exchange(label="alice", url=url, response_body=body))
    assert omap.is_shared("5") is False
    # Identical POST responses are not fetches.
    omap.observe(_exchange(label="alice", method="POST", url=url,
                           response_body=body))
    omap.observe(_exchange(label="bob", method="POST", url=url,
                           response_body=body))
    assert omap.is_shared("5") is False
    # Identical error bodies are not fetches either.
    omap.observe(_exchange(label="alice", url=url, status=500,
                           response_body=body))
    omap.observe(_exchange(label="bob", url=url, status=500,
                           response_body=body))
    assert omap.is_shared("5") is False


def test_shared_object_inside_differing_list_responses():
    """Public objects are usually seen inside list responses whose
    whole body differs per identity (different page contents). The
    object's own JSON slice is what must match: post 9 appears
    identically in both identities' recent-posts lists, so it is
    shared even though the two list bodies are not identical."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/community/posts/recent"
    omap.observe(_exchange(
        label="alice", url=url,
        response_body='{"posts": [{"id": 9, "title": "t", "author_id": 3}]}',
    ))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"posts": [{"id": 9, "title": "t", "author_id": 3},'
                      ' {"id": 10, "title": "u", "author_id": 4}]}',
    ))
    assert omap.is_shared("9") is True
    assert omap.is_shared("10") is False
    # The double claims are still recorded conflicts (the post's
    # author_id double-claims too); shared is the separate signal
    # that explains them — the author reference rides inside the
    # identical post slice, so it is marked shared as well.
    assert omap.conflicts() == [("9", "alice", "bob"), ("3", "alice", "bob")]
    assert omap.is_shared("3") is True


def test_shared_when_list_representations_differ_in_volatile_fields():
    """The crAPI posts/recent case: the same public post appears in
    both identities' list responses, but the containing objects are
    not identical — a counter moved and a timestamp differs — so the
    identical-content rule cannot fire. The core projections agree
    (volatile fields removed), so the post is marked shared."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/community/posts/recent"
    omap.observe(_exchange(
        label="alice", url=url,
        response_body='{"posts": [{"id": 9, "title": "t", "content": "c",'
                      ' "author_id": 3, "comment_count": 1,'
                      ' "updated_at": "2026-12-01T10:00:00Z"}]}',
    ))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"posts": [{"id": 9, "title": "t", "content": "c",'
                      ' "author_id": 3, "comment_count": 4,'
                      ' "updated_at": "2026-12-03T09:30:00Z"}]}',
    ))
    assert omap.is_shared("9") is True


def test_shared_when_representations_nest_differently():
    """One identity's list nests the author reference as an object;
    the other's flattens it to `author_id`. Path normalisation
    lands the nested `author.id` on the same key as the flat
    `author_id`, so the scalar cores are equal and the post is
    marked shared."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/community/posts/recent"
    omap.observe(_exchange(
        label="alice", url=url,
        response_body='{"posts": [{"id": 9, "title": "t", "content": "c",'
                      ' "author": {"id": 3}}]}',
    ))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"posts": [{"id": 9, "title": "t", "content": "c",'
                      ' "author_id": 3}]}',
    ))
    assert omap.is_shared("9") is True


def test_not_shared_when_representation_strips_a_field():
    """A thinner representation is NOT sharing evidence: a server
    that strips a private field (here `owner_email`) when answering
    a non-owner produces exactly this shape, and marking it shared
    would reclassify a genuine leak as public content. The cores
    differ, so no mark — the sample export's policy-violation demo
    depends on this."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:3000/api/things/42"
    omap.observe(_exchange(
        label="alice", url=url,
        response_body='{"id": 42, "name": "alice-thing",'
                      ' "secret": "a-secret",'
                      ' "owner_email": "alice@example.com"}',
    ))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"id": 42, "name": "alice-thing",'
                      ' "secret": "a-secret"}',
    ))
    assert omap.is_shared("42") is False


def test_not_shared_when_core_fields_contradict():
    """Same ID, same family, but a core scalar differs — genuinely
    different content per identity, not a representation change."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/community/posts/recent"
    omap.observe(_exchange(
        label="alice", url=url,
        response_body='{"posts": [{"id": 9, "title": "alice draft",'
                      ' "content": "c", "author_id": 3}]}',
    ))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"posts": [{"id": 9, "title": "bob other",'
                      ' "content": "c", "author_id": 3}]}',
    ))
    assert omap.is_shared("9") is False


def test_not_shared_when_object_core_too_thin():
    """An object whose only other scalar is itself an ID field has
    no core projection: even near-identical slices (differing only
    in a nested field) must not be marked shared on so little
    evidence."""
    omap = OwnershipMap()
    url = "http://127.0.0.1:8888/api/things"
    omap.observe(_exchange(
        label="alice", url=url,
        response_body='{"things": [{"id": 5, "owner_id": 7, "meta": {"a": 1}}]}',
    ))
    omap.observe(_exchange(
        label="bob", url=url,
        response_body='{"things": [{"id": 5, "owner_id": 7, "meta": {"a": 2}}]}',
    ))
    assert omap.is_shared("5") is False

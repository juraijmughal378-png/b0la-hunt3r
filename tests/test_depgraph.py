"""Tests for the spec dependency graph (`depgraph.py`).

Synthetic specs only — no lab, no network. The cases pin the
two edge rules (shared collection prefix + parameter/id match)
and the unresolved-consumer bucket.
"""
from __future__ import annotations

from b0la_hunt3r.depgraph import (
    build_dependency_graph,
    producer_id_fields,
)
from b0la_hunt3r.models import Operation

SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "mini", "version": "1"},
    "paths": {
        "/api/posts": {
            "post": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "string"},
                                        "title": {"type": "string"},
                                    },
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/posts/{postId}": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"id": {"type": "string"}},
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/vehicles": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "uuid": {"type": "string"},
                                            "vin": {"type": "string"},
                                        },
                                    },
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/vehicles/{vehicleId}/location": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"carId": {"type": "string"}},
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/orders": {
            "post": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "integer"},
                                        "message": {"type": "string"},
                                    },
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/orders/{order_id}": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"id": {"type": "integer"}},
                                }
                            }
                        }
                    }
                }
            },
            "put": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"id": {"type": "integer"}},
                                }
                            }
                        }
                    }
                }
            },
        },
        "/api/orphans/{orphanId}": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"id": {"type": "string"}},
                                }
                            }
                        }
                    }
                }
            }
        },
        "/api/plain": {
            "get": {
                "responses": {
                    "200": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"message": {"type": "string"}},
                                }
                            }
                        }
                    }
                }
            }
        },
    },
}


def test_producer_id_fields():
    op = Operation(method="POST", path="/api/posts")
    assert producer_id_fields(SPEC, op) == {"id"}
    list_op = Operation(method="GET", path="/api/vehicles")
    assert producer_id_fields(SPEC, list_op) == {"uuid"}
    plain_op = Operation(method="GET", path="/api/plain")
    assert producer_id_fields(SPEC, plain_op) == set()


def test_edges_for_posts_orders_vehicles():
    graph = build_dependency_graph(SPEC)
    by_consumer = {}
    for edge in graph.edges:
        by_consumer.setdefault(
            (edge.consumer.method, edge.consumer.path), []
        ).append(edge)
    # POST /api/posts -> GET /api/posts/{postId} via the shared prefix.
    posts = by_consumer[("GET", "/api/posts/{postId}")]
    assert len(posts) == 1
    assert posts[0].producer.method == "POST"
    assert posts[0].producer.path == "/api/posts"
    assert posts[0].id_field == "id"
    # POST /api/orders feeds both GET and PUT /api/orders/{order_id};
    # so does the PUT itself — an update returns the object with its id,
    # so a consumer can have several producers.
    get_order = by_consumer[("GET", "/api/orders/{order_id}")]
    assert {e.producer.method for e in get_order} == {"POST", "PUT"}
    assert all(e.id_field == "id" for e in get_order)
    put_order = by_consumer[("PUT", "/api/orders/{order_id}")]
    assert {e.producer.method for e in put_order} == {"POST", "GET"}
    # A GET list is a producer too: /api/vehicles -> .../location.
    vehicles = by_consumer[("GET", "/api/vehicles/{vehicleId}/location")]
    assert len(vehicles) == 1
    assert vehicles[0].producer.method == "GET"
    assert vehicles[0].id_field == "uuid"


def test_unresolved_consumer_has_no_producer():
    graph = build_dependency_graph(SPEC)
    unresolved = {(op.method, op.path) for op in graph.unresolved}
    assert ("GET", "/api/orphans/{orphanId}") in unresolved
    # Resolved consumers are not in the bucket.
    assert ("GET", "/api/posts/{postId}") not in unresolved
    assert ("GET", "/api/orders/{order_id}") not in unresolved


def test_no_self_edges_and_no_edges_without_params():
    graph = build_dependency_graph(SPEC)
    for edge in graph.edges:
        assert edge.producer != edge.consumer
        assert "{" in edge.consumer.path

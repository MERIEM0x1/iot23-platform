"""Checks that the three services are reachable. Run after `make up`."""
import pytest
from iot23 import config

pytestmark = pytest.mark.integration


def test_mongo():
    from pymongo import MongoClient
    c = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=3000)
    assert c.admin.command("ping")["ok"] == 1


def test_neo4j():
    from neo4j import GraphDatabase
    with GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD)) as d:
        d.verify_connectivity()


def test_redis():
    import redis
    assert redis.Redis(host=config.REDIS_HOST, port=config.REDIS_PORT).ping()

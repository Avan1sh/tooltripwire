import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from tooltripwire.store import Store


def test_a_new_database_can_be_opened_by_many_at_once(tmp_path):
    """A client starts all of its servers together, also the very first time."""
    count = 8
    with ThreadPoolExecutor(count) as pool:
        for attempt in range(30):
            path = tmp_path / str(attempt) / "state.db"
            together = threading.Barrier(count)

            def start(_, path=path, together=together):
                together.wait()
                store = Store(path)
                store.start_session("srv", "x")
                salt = store.salt
                store.close()
                return salt

            assert len(set(pool.map(start, range(count)))) == 1


def test_approving_while_proxies_read(tmp_path):
    """`review` runs next to live proxies, which look up approvals all the time."""
    path = tmp_path / "state.db"
    writer = Store(path)
    writer.approve("srv", "tool:first", 1)
    together = threading.Barrier(4)
    done = threading.Event()

    def read(_):
        store = Store(path)
        together.wait()
        while not done.is_set():
            assert store.approved_definition("srv", "tool:first") == 1
        store.close()

    with ThreadPoolExecutor(3) as pool:
        readers = [pool.submit(read, n) for n in range(3)]
        together.wait()
        try:
            for number in range(200):
                writer.approve("srv", f"tool:{number}", {"n": number})
        finally:
            done.set()
        for reader in readers:
            reader.result()
    assert writer.approved_definition("srv", "tool:199") == {"n": 199}


def test_databases_of_other_versions(tmp_path):
    path = tmp_path / "state.db"
    Store(path).close()
    db = sqlite3.connect(path)
    db.executescript("DROP TABLE approved; PRAGMA user_version = 1;")
    store = Store(path)  # An older database gains what is missing.
    assert not store.has_approvals("srv")
    store.close()
    db.execute("PRAGMA user_version = 99")
    db.close()
    with pytest.raises(sqlite3.DatabaseError, match="newer version"):
        Store(path)

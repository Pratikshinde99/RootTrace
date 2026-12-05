"""
app/tests/test_sqlite_reliability.py

Verification tests for Task 2.3 — SQLite Reliability, Foreign Key Enforcement,
WAL mode, busy timeout, and concurrent transaction safety.
"""

import threading
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError

from app.db.session import Base, configure_sqlite_connection
from app.models.db import ScanModel, PackageModel, FindingModel, DependencyModel


@pytest.fixture
def sqlite_test_db(tmp_path):
    """Provides a real file-based SQLite database to verify WAL mode and Pragmas."""
    db_file = tmp_path / "test_reliability.db"
    db_url = f"sqlite:///{db_file}"
    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False},
        future=True,
    )
    event.listen(engine, "connect", configure_sqlite_connection)
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
    yield engine, session_factory
    engine.dispose()


class TestSQLiteReliability:
    """Verifies SQLite engine connection event hooks and constraint integrity."""

    def test_app_engine_configured(self):
        """Verify the global application engine in session.py has pragmas configured."""
        from app.db.session import engine
        with engine.connect() as conn:
            fk_res = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
            assert fk_res == 1, "App engine must enforce foreign keys"
            timeout_res = conn.exec_driver_sql("PRAGMA busy_timeout").scalar()
            assert timeout_res == 10000, f"App engine busy timeout must be 10000, got {timeout_res}"

    def test_sqlite_pragmas_configured(self, sqlite_test_db):
        """Verify foreign_keys=ON, journal_mode=WAL, and busy_timeout=10000 on real DB."""
        engine, _ = sqlite_test_db
        with engine.connect() as conn:
            fk_res = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
            assert fk_res == 1, "Foreign keys must be strictly enforced"

            journal_res = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
            assert journal_res.lower() == "wal", f"Journal mode should be WAL, got {journal_res}"

            timeout_res = conn.exec_driver_sql("PRAGMA busy_timeout").scalar()
            assert timeout_res == 10000, f"Busy timeout must be 10000ms, got {timeout_res}"

    def test_foreign_key_enforcement_blocks_orphans(self, sqlite_test_db):
        """Verify that inserting a package with a non-existent scan_id violates foreign keys."""
        _, session_factory = sqlite_test_db
        session = session_factory()
        try:
            # Attempt to create package referencing non-existent scan
            orphan_pkg = PackageModel(
                scan_id="non-existent-scan-id-12345",
                name="vulnerable-lib",
                version="1.0.0",
                depth=1,
            )
            session.add(orphan_pkg)
            with pytest.raises(IntegrityError):
                session.commit()
        finally:
            session.rollback()
            session.close()

    def test_cascade_delete_removes_children(self, sqlite_test_db):
        """Verify deleting a Scan cascades and deletes related packages and dependencies."""
        _, session_factory = sqlite_test_db
        session = session_factory()
        try:
            scan = ScanModel(id="scan-cascade-test", status="completed")
            session.add(scan)
            session.commit()

            pkg = PackageModel(scan_id=scan.id, name="dep-a", version="1.0.0", depth=1)
            dep = DependencyModel(
                scan_id=scan.id, parent_name="root", child_name="dep-a", depth=1
            )
            session.add_all([pkg, dep])
            session.commit()

            assert session.query(PackageModel).filter_by(scan_id=scan.id).count() == 1
            assert session.query(DependencyModel).filter_by(scan_id=scan.id).count() == 1

            # Delete parent scan
            session.delete(scan)
            session.commit()

            # Children should be gone via cascade
            assert session.query(PackageModel).filter_by(scan_id=scan.id).count() == 0
            assert session.query(DependencyModel).filter_by(scan_id=scan.id).count() == 0
        finally:
            session.close()

    def test_concurrent_read_write_operations(self, sqlite_test_db):
        """Verify concurrent threads reading and writing under WAL mode without locking."""
        _, session_factory = sqlite_test_db
        errors = []

        def worker_write(thread_id: int):
            session = session_factory()
            try:
                scan = ScanModel(id=f"scan-thread-{thread_id}", status="completed")
                session.add(scan)
                session.commit()

                for j in range(5):
                    pkg = PackageModel(
                        scan_id=scan.id,
                        name=f"pkg-{thread_id}-{j}",
                        version="1.0.0",
                        depth=1,
                    )
                    session.add(pkg)
                session.commit()
            except Exception as exc:
                errors.append(exc)
            finally:
                session.close()

        def worker_read():
            session = session_factory()
            try:
                for _ in range(10):
                    _ = session.query(ScanModel).all()
            except Exception as exc:
                errors.append(exc)
            finally:
                session.close()

        threads = []
        for i in range(4):
            threads.append(threading.Thread(target=worker_write, args=(i,)))
            threads.append(threading.Thread(target=worker_read))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0, f"Concurrent workers encountered errors: {errors}"


import argparse

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from backend.config import Settings
from backend.models import FINDING_STATUSES, Base


def make_engine(url):
    engine = create_engine(url, pool_pre_ping=True)
    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
    return engine


def make_session_factory(engine):
    return sessionmaker(engine, expire_on_commit=False)


def main():
    parser = argparse.ArgumentParser(description="Initialize an empty MVP database")
    parser.add_argument("command", choices=["init"])
    parser.parse_args()
    engine = make_engine(Settings().database_url)
    try:
        Base.metadata.create_all(engine)
        if engine.dialect.name == "postgresql":
            # create_all never alters an existing table: widen the status check for 'not_listed' in place.
            with engine.begin() as connection:
                connection.execute(text("ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_status_check"))
                connection.execute(text(f"ALTER TABLE findings ADD CONSTRAINT findings_status_check CHECK (status IN {FINDING_STATUSES})"))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()

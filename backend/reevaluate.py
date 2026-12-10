"""Re-run the rule engine on stored scan results after the ruleset changes (no network access).

Each domain's latest evaluated result per mode gets a new evaluation under the current
RULESET_VERSION; older evaluations stay in the database for comparison.
"""
from sqlalchemy import select

from backend.config import Settings
from backend.database import make_engine, make_session_factory
from backend.models import Evaluation, Finding, ScanResult
from backend.statistics import latest_evaluations
from rules.engine import RULESET_VERSION, evaluate


def reevaluate(sessions, modes=("live", "baseline", "demo")):
    created = 0
    with sessions() as db:
        for mode in modes:
            latest = latest_evaluations(mode)
            rows = db.execute(select(ScanResult, Evaluation.ruleset_version)
                              .join(Evaluation, Evaluation.result_id == ScanResult.id)
                              .join(latest, latest.c.id == Evaluation.id)).all()
            for result, ruleset in rows:
                if ruleset == RULESET_VERSION:
                    continue
                output = evaluate(result.normalized, result.id, result.finished_at)
                findings = output.pop("findings")
                evaluation = Evaluation(result_id=result.id, **output)
                db.add(evaluation)
                db.flush()
                db.add_all([Finding(evaluation_id=evaluation.id, **finding) for finding in findings])
                created += 1
            db.commit()
    return created


def main():
    engine = make_engine(Settings().database_url)
    try:
        print(f"Created {reevaluate(make_session_factory(engine))} evaluations with {RULESET_VERSION}.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()

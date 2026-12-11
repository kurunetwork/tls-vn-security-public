from sqlalchemy import select

from backend.models import Domain, Evaluation, Finding, JobEvent, ScanResult
from backend.schemas import DomainRead, EvaluationRead, EventRead, FindingRead, JobRead, ResultRead


def result_payload(db, result):
    evaluations = []
    for evaluation in db.scalars(select(Evaluation).where(Evaluation.result_id == result.id)
                                 .order_by(Evaluation.created_at.desc(), Evaluation.id.desc())):
        findings = db.scalars(select(Finding).where(Finding.evaluation_id == evaluation.id).order_by(Finding.rule_id)).all()
        fields = {key: getattr(evaluation, key) for key in EvaluationRead.model_fields if key != "findings"}
        evaluations.append(EvaluationRead(**fields, findings=[FindingRead.model_validate(item) for item in findings]))
    fields = {key: getattr(result, key) for key in ResultRead.model_fields if key != "evaluations"}
    return ResultRead(**fields, evaluations=evaluations)


def job_report(db, job):
    results = db.scalars(select(ScanResult).where(ScanResult.job_id == job.id).order_by(ScanResult.started_at, ScanResult.id)).all()
    return {"domain": DomainRead.model_validate(db.get(Domain, job.domain_id)).model_dump(mode="json"),
            "job": JobRead.model_validate(job).model_dump(mode="json"),
            "events": [EventRead.model_validate(item).model_dump(mode="json") for item in db.scalars(
                select(JobEvent).where(JobEvent.job_id == job.id).order_by(JobEvent.revision))],
            "results": [result_payload(db, result).model_dump(mode="json") for result in results],
            "limitations": ["Bản thử kiểm tra tập con các quy tắc NIST/BSI và không chứng nhận tuân thủ đầy đủ.",
                            "Điểm rủi ro là mức phạt quan sát được của đồ án. Đọc kèm độ đầy đủ và số quy tắc chưa đủ dữ liệu.",
                            "Kết quả phản ánh điểm đo (endpoint), địa chỉ IP và thời điểm đo. Không mặc định quy kết cho máy chủ gốc (origin).",
                            "Chế độ minh họa dùng dữ liệu tổng hợp. Tập tham chiếu dùng dữ liệu lịch sử từ các lượt đo trước."]}

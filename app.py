"""
SmartResumeScreener - Automated Event-Driven Resume Screening on AWS
--------------------------------------------------------------------
Backend application using Python, Flask, and Boto3 with:
- Amazon S3: Resume storage, report archival, and S3 Event Notifications
- Amazon SQS: Event-driven queue decoupling resume intake from processing
- Amazon Textract: Automated text extraction from PDF resumes
- Amazon DynamoDB: Persistent storage for users, job openings, and candidate profiles
- Amazon SNS: Automated email alerts for high-scoring candidates
- AWS IAM: Credential-free access via EC2 Instance Profile Role
"""

import csv
import hmac
import io
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from functools import wraps

import boto3
from boto3.dynamodb.conditions import Attr
from botocore.exceptions import BotoCoreError, ClientError
from docx import Document
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# Load environment variables from .env if present
load_dotenv()

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
S3_BUCKET_NAME = os.environ.get("S3_BUCKET_NAME", "")
SQS_QUEUE_URL = os.environ.get("SQS_QUEUE_URL", "")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")

DDB_USERS_TABLE = os.environ.get("DDB_USERS_TABLE", "SRS_Users")
DDB_JOBS_TABLE = os.environ.get("DDB_JOBS_TABLE", "SRS_Jobs")
DDB_CANDIDATES_TABLE = os.environ.get("DDB_CANDIDATES_TABLE", "SRS_Candidates")

ALLOWED_EXTENSIONS = {"pdf", "docx", "txt"}
ALERT_SCORE_THRESHOLD = float(os.environ.get("ALERT_SCORE_THRESHOLD", "75"))
MAX_UPLOAD_MB = 10

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("SmartResumeScreener")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-secret-key-in-env")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def get_csrf_token():
    """Return or generate a per-session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.context_processor
def inject_csrf_token():
    """Expose csrf_token() helper to all Jinja2 templates."""
    return {"csrf_token": get_csrf_token}


@app.before_request
def verify_csrf_token():
    """Validate CSRF token on every state-changing POST request."""
    if request.method == "POST":
        session_token = session.get("csrf_token", "")
        submitted_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not session_token or not submitted_token or not hmac.compare_digest(session_token, submitted_token):
            flash("Invalid or missing CSRF security token. Please reload the page and try again.", "danger")
            user = get_current_user()
            if user:
                return render_template(
                    "dashboard.html",
                    user=user,
                    jobs=[],
                    candidates=[],
                    users_list=[],
                    stats={"total": 0, "processed": 0, "shortlisted": 0, "queued": 0, "avg_score": 0},
                    access_error="400 Bad Request: Invalid or missing CSRF security token.",
                ), 400
            return render_template("login.html"), 400

# ---------------------------------------------------------------------------
# AWS Boto3 Clients (uses IAM Role on EC2 or local AWS credentials)
# ---------------------------------------------------------------------------
s3_client = boto3.client("s3", region_name=AWS_REGION)
sqs_client = boto3.client("sqs", region_name=AWS_REGION)
textract_client = boto3.client("textract", region_name=AWS_REGION)
sns_client = boto3.client("sns", region_name=AWS_REGION)
dynamodb = boto3.resource("dynamodb", region_name=AWS_REGION)

users_table = dynamodb.Table(DDB_USERS_TABLE)
jobs_table = dynamodb.Table(DDB_JOBS_TABLE)
candidates_table = dynamodb.Table(DDB_CANDIDATES_TABLE)

# ---------------------------------------------------------------------------
# Constants for Extraction & Consistent Scoring
# ---------------------------------------------------------------------------
COMMON_SKILLS = [
    "python", "java", "javascript", "typescript", "c++", "c#", "go", "rust", "php",
    "ruby", "html", "css", "react", "angular", "vue", "node.js", "flask", "django",
    "fastapi", "spring boot", "sql", "mysql", "postgresql", "mongodb", "redis",
    "aws", "amazon web services", "s3", "ec2", "lambda", "dynamodb", "sqs", "sns",
    "textract", "iam", "cloudformation", "docker", "kubernetes", "git", "github",
    "linux", "ci/cd", "jenkins", "terraform", "machine learning", "deep learning",
    "data analysis", "pandas", "numpy", "scikit-learn", "tensorflow", "pytorch",
    "power bi", "tableau", "excel", "statistics", "nlp", "rest api", "graphql",
    "microservices", "agile", "scrum", "jira", "unit testing", "pytest",
]

EDUCATION_RANKS = {
    "None": 0,
    "Diploma": 1,
    "Bachelor": 2,
    "Master": 3,
    "PhD": 4,
}

EDUCATION_KEYWORDS = [
    ("PhD", [r"\bph\.?d\b", r"\bdoctorate\b", r"\bdoctor of philosophy\b"]),
    ("Master", [r"\bm\.?tech\b", r"\bm\.?sc\b", r"\bm\.?s\.?\b", r"\bmca\b", r"\bmba\b", r"\bmaster(?:'s)?\b"]),
    ("Bachelor", [r"\bb\.?tech\b", r"\bb\.?e\.?\b", r"\bb\.?sc\b", r"\bbca\b", r"\bb\.?a\.?\b", r"\bbachelor(?:'s)?\b"]),
    ("Diploma", [r"\bdiploma\b", r"\bassociate degree\b"]),
]

VALID_ROLES = {"Admin", "Recruiter", "Reviewer"}
VALID_CANDIDATE_STATUSES = {"QUEUED", "PROCESSED", "SHORTLISTED", "REJECTED", "FAILED"}

worker_started = False
worker_lock = threading.Lock()


# ---------------------------------------------------------------------------
# DynamoDB Serialization Helpers
# ---------------------------------------------------------------------------
def to_ddb_item(data):
    """Recursively convert Python floats to Decimal for DynamoDB compatibility."""
    if isinstance(data, float):
        return Decimal(str(round(data, 2)))
    if isinstance(data, dict):
        return {k: to_ddb_item(v) for k, v in data.items()}
    if isinstance(data, list):
        return [to_ddb_item(v) for v in data]
    return data


def from_ddb_item(data):
    """Recursively convert DynamoDB Decimals to int/float for JSON & templates."""
    if isinstance(data, Decimal):
        return int(data) if data % 1 == 0 else float(data)
    if isinstance(data, dict):
        return {k: from_ddb_item(v) for k, v in data.items()}
    if isinstance(data, list):
        return [from_ddb_item(v) for v in data]
    return data


def scan_all(table):
    """Read all items from a DynamoDB table handling pagination."""
    items = []
    response = table.scan()
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response:
        response = table.scan(ExclusiveStartKey=response["LastEvaluatedKey"])
        items.extend(response.get("Items", []))
    return [from_ddb_item(item) for item in items]


def utc_now_iso():
    """Return current UTC timestamp as readable ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def allowed_file(filename):
    """Check whether filename has an allowed resume extension."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


# ---------------------------------------------------------------------------
# Seed Default Demo Data (Runs Safely on First Startup)
# ---------------------------------------------------------------------------
def ensure_seed_data():
    """Create starter users and sample job openings if DynamoDB tables are empty."""
    try:
        existing_users = users_table.scan(Limit=1).get("Items", [])
        if not existing_users:
            starter_users = [
                {
                    "username": "admin",
                    "password_hash": generate_password_hash("Admin@123"),
                    "role": "Admin",
                    "full_name": "HR Administrator",
                    "assigned_department": "All",
                    "created_at": utc_now_iso(),
                },
                {
                    "username": "recruiter",
                    "password_hash": generate_password_hash("Recruiter@123"),
                    "role": "Recruiter",
                    "full_name": "Priya Nair (Recruiter)",
                    "assigned_department": "Engineering",
                    "created_at": utc_now_iso(),
                },
                {
                    "username": "reviewer",
                    "password_hash": generate_password_hash("Reviewer@123"),
                    "role": "Reviewer",
                    "full_name": "Arjun Mehta (Tech Reviewer)",
                    "assigned_department": "Engineering",
                    "created_at": utc_now_iso(),
                },
            ]
            for user in starter_users:
                users_table.put_item(Item=to_ddb_item(user))
            logger.info("Seeded default RBAC demo users into %s.", DDB_USERS_TABLE)

        existing_jobs = jobs_table.scan(Limit=1).get("Items", [])
        if not existing_jobs:
            starter_jobs = [
                {
                    "job_id": "JOB-101",
                    "title": "Python Cloud Developer",
                    "department": "Engineering",
                    "required_skills": ["python", "aws", "flask", "dynamodb", "s3", "sql", "git"],
                    "min_experience_years": 1,
                    "min_education": "Bachelor",
                    "created_by": "admin",
                    "created_at": utc_now_iso(),
                },
                {
                    "job_id": "JOB-102",
                    "title": "Data Analyst",
                    "department": "Analytics",
                    "required_skills": ["python", "sql", "excel", "power bi", "tableau", "pandas", "statistics"],
                    "min_experience_years": 1,
                    "min_education": "Bachelor",
                    "created_by": "admin",
                    "created_at": utc_now_iso(),
                },
            ]
            for job in starter_jobs:
                jobs_table.put_item(Item=to_ddb_item(job))
            logger.info("Seeded sample job openings into %s.", DDB_JOBS_TABLE)
    except (ClientError, BotoCoreError) as exc:
        logger.warning("Could not seed initial DynamoDB data yet: %s", exc)


# ---------------------------------------------------------------------------
# Role-Based Access Control (RBAC) Helpers
# ---------------------------------------------------------------------------
def get_current_user():
    """Return logged-in user info stored in session, or None."""
    return session.get("user")


def login_required(view_func):
    """Redirect unauthenticated requests to the login page."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not get_current_user():
            flash("Please sign in to access the portal.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles):
    """Restrict route access to specified RBAC roles."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if not user:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("login"))
            if user.get("role") not in allowed_roles:
                return render_template(
                    "dashboard.html",
                    user=user,
                    jobs=[],
                    candidates=[],
                    users_list=[],
                    stats={"total": 0, "processed": 0, "shortlisted": 0, "queued": 0, "avg_score": 0},
                    access_error="403 Forbidden: Your role does not have permission for that action.",
                ), 403
            return view_func(*args, **kwargs)
        return wrapped
    return decorator


def mask_email(email):
    """Mask email address for Reviewer privacy protection."""
    if not email or "@" not in email or email == "Not Found":
        return "Hidden"
    local, domain = email.split("@", 1)
    visible = local[0] if local else "*"
    return f"{visible}***@{domain}"


def mask_phone(phone):
    """Mask phone number keeping only last 4 digits."""
    if not phone or phone == "Not Found":
        return "Hidden"
    digits = re.sub(r"\D", "", phone)
    if len(digits) < 4:
        return "****"
    return f"******{digits[-4:]}"


def filter_and_mask_candidates(candidates, user):
    """Enforce department visibility and PII masking based on user role."""
    role = user.get("role")
    dept = user.get("assigned_department", "All")
    username = user.get("username")
    visible = []

    for item in candidates:
        cand = dict(item)
        cand_dept = cand.get("department", "General")

        if role == "Admin":
            cand["pii_masked"] = False
            visible.append(cand)
        elif role == "Recruiter":
            if dept == "All" or cand_dept == dept or cand.get("uploaded_by") == username:
                cand["pii_masked"] = False
                visible.append(cand)
        elif role == "Reviewer":
            if dept == "All" or cand_dept == dept:
                cand["email"] = mask_email(cand.get("email", ""))
                cand["phone"] = mask_phone(cand.get("phone", ""))
                cand["pii_masked"] = True
                visible.append(cand)

    visible.sort(key=lambda c: (c.get("score", 0), c.get("created_at", "")), reverse=True)
    return visible


# ---------------------------------------------------------------------------
# Resume Text Extraction (PDF via Amazon Textract, DOCX via python-docx, TXT)
# ---------------------------------------------------------------------------
def extract_text_from_pdf_textract(bucket, s3_key):
    """Use Amazon Textract asynchronous API to extract text from single/multi-page PDF."""
    start_resp = textract_client.start_document_text_detection(
        DocumentLocation={"S3Object": {"Bucket": bucket, "Name": s3_key}}
    )
    job_id = start_resp["JobId"]
    logger.info("Started Textract job %s for s3://%s/%s", job_id, bucket, s3_key)

    max_wait_seconds = 120
    elapsed = 0
    result = None

    while elapsed < max_wait_seconds:
        result = textract_client.get_document_text_detection(JobId=job_id)
        status = result.get("JobStatus")
        if status == "SUCCEEDED":
            break
        if status == "FAILED":
            raise RuntimeError(result.get("StatusMessage", "Amazon Textract job failed."))
        time.sleep(2)
        elapsed += 2

    if not result or result.get("JobStatus") != "SUCCEEDED":
        raise TimeoutError("Amazon Textract timed out while extracting PDF text.")

    lines = []
    next_token = None
    first_page = result
    while True:
        page_data = first_page if next_token is None else textract_client.get_document_text_detection(
            JobId=job_id, NextToken=next_token
        )
        for block in page_data.get("Blocks", []):
            if block.get("BlockType") == "LINE" and block.get("Text"):
                lines.append(block["Text"])
        next_token = page_data.get("NextToken")
        if not next_token:
            break

    return "\n".join(lines)


def extract_text_from_docx_bytes(file_bytes):
    """Extract paragraph and table text from a Word (.docx) resume."""
    doc = Document(io.BytesIO(file_bytes))
    chunks = [p.text.strip() for p in doc.paragraphs if p.text and p.text.strip()]
    for table in doc.tables:
        for row in table.rows:
            row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
            if row_text:
                chunks.append(row_text)
    return "\n".join(chunks)


def extract_resume_text(bucket, s3_key):
    """Route resume text extraction based on file extension."""
    ext = s3_key.rsplit(".", 1)[-1].lower() if "." in s3_key else ""
    if ext == "pdf":
        return extract_text_from_pdf_textract(bucket, s3_key), "PDF"

    obj = s3_client.get_object(Bucket=bucket, Key=s3_key)
    raw_bytes = obj["Body"].read()

    if ext == "docx":
        return extract_text_from_docx_bytes(raw_bytes), "DOCX"
    if ext == "txt":
        try:
            return raw_bytes.decode("utf-8"), "TXT"
        except UnicodeDecodeError:
            return raw_bytes.decode("latin-1", errors="ignore"), "TXT"

    raise ValueError(f"Unsupported resume format: .{ext}")


# ---------------------------------------------------------------------------
# Structured Profile Extraction & Consistent Scoring Engine
# ---------------------------------------------------------------------------
def extract_name(text, fallback_filename):
    """Extract candidate name from top resume lines or fallback to filename."""
    skip_words = {
        "resume", "curriculum vitae", "cv", "profile", "summary", "objective",
        "contact", "email", "phone", "address", "linkedin", "github", "experience",
    }
    for raw_line in text.splitlines()[:12]:
        line = raw_line.strip()
        if not line or len(line) < 3 or len(line) > 55:
            continue
        lower = line.lower()
        if any(w in lower for w in skip_words):
            continue
        if "@" in line or "http" in lower or any(ch.isdigit() for ch in line):
            continue
        cleaned = re.sub(r"[^A-Za-z.\s'-]", "", line).strip()
        words = cleaned.split()
        if 1 <= len(words) <= 4 and all(len(w) >= 2 for w in words):
            return cleaned.title()

    stem = fallback_filename.rsplit(".", 1)[0]
    if "__" in stem:
        stem = stem.split("__", 1)[1]
    return re.sub(r"[_-]+", " ", stem).strip().title() or "Unknown Candidate"


def extract_experience_years(text):
    """Estimate years of experience from explicit mentions or year ranges."""
    explicit_matches = re.findall(
        r"(\d+(?:\.\d+)?)\s*\+?\s*(?:years?|yrs?)\s*(?:of)?\s*(?:experience|exp|work)?",
        text,
        flags=re.IGNORECASE,
    )
    if explicit_matches:
        values = [float(m) for m in explicit_matches if float(m) <= 40]
        if values:
            return round(max(values), 1)

    current_year = datetime.now(timezone.utc).year
    ranges = re.findall(
        r"\b(20\d{2}|19\d{2})\s*[-–to]+\s*(20\d{2}|present|current|now)\b",
        text,
        flags=re.IGNORECASE,
    )
    total_years = 0
    for start_str, end_str in ranges:
        start_y = int(start_str)
        end_y = current_year if end_str.lower() in {"present", "current", "now"} else int(end_str)
        if 1980 <= start_y <= end_y <= current_year + 1:
            total_years += max(0, end_y - start_y)
    return float(min(total_years, 40))


def extract_education(text):
    """Detect highest education level mentioned in resume text."""
    for level, patterns in EDUCATION_KEYWORDS:
        for pat in patterns:
            if re.search(pat, text, flags=re.IGNORECASE):
                return level
    return "None"


def skill_present(skill, text_lower):
    """Match a skill cleanly without substring false positives."""
    skill_clean = skill.strip().lower()
    if not skill_clean:
        return False
    escaped = re.escape(skill_clean)
    pattern = rf"(?<![a-z0-9]){escaped}(?![a-z0-9])"
    return re.search(pattern, text_lower) is not None


def extract_phone(text):
    """Extract first realistic phone number (>= 10 digits) avoiding year ranges."""
    pattern = r"(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,5}\)?[\s.-]?)?\d{3,5}[\s.-]?\d{3,5}"
    for match in re.finditer(pattern, text):
        candidate_str = match.group(0).strip()
        digits = re.sub(r"\D", "", candidate_str)
        if 10 <= len(digits) <= 15:
            return candidate_str
    return "Not Found"


def extract_candidate_profile(text, job_data, filename):
    """Parse structured fields (name, email, phone, skills, experience, education)."""
    email_match = re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text)

    text_lower = text.lower()
    required_skills = [s.strip().lower() for s in job_data.get("required_skills", []) if s.strip()]
    vocab = sorted(set(COMMON_SKILLS + required_skills))
    found_skills = [skill for skill in vocab if skill_present(skill, text_lower)]

    return {
        "name": extract_name(text, filename),
        "email": email_match.group(0) if email_match else "Not Found",
        "phone": extract_phone(text),
        "skills": found_skills,
        "experience_years": extract_experience_years(text),
        "education": extract_education(text),
    }


def score_candidate(profile, job_data):
    """
    Score candidate consistently out of 100:
    - Skills Match: 60 points
    - Experience Match: 25 points
    - Education Match: 15 points
    """
    req_skills = [s.strip().lower() for s in job_data.get("required_skills", []) if s.strip()]
    cand_skills_set = set(profile.get("skills", []))

    if req_skills:
        matched = [s for s in req_skills if s in cand_skills_set]
        missing = [s for s in req_skills if s not in cand_skills_set]
        skills_score = round((len(matched) / len(req_skills)) * 60, 1)
    else:
        matched = sorted(cand_skills_set)
        missing = []
        skills_score = 60.0

    min_exp = float(job_data.get("min_experience_years", 0) or 0)
    cand_exp = float(profile.get("experience_years", 0) or 0)
    if min_exp <= 0 or cand_exp >= min_exp:
        exp_score = 25.0
    else:
        exp_score = round((cand_exp / min_exp) * 25, 1)

    min_edu = job_data.get("min_education", "Bachelor")
    req_rank = EDUCATION_RANKS.get(min_edu, 2)
    cand_rank = EDUCATION_RANKS.get(profile.get("education", "None"), 0)
    if cand_rank >= req_rank:
        edu_score = 15.0
    elif cand_rank == max(0, req_rank - 1) and cand_rank > 0:
        edu_score = 8.0
    else:
        edu_score = 0.0

    total_score = round(min(100.0, skills_score + exp_score + edu_score), 1)
    return {
        "score": total_score,
        "matched_skills": matched,
        "missing_skills": missing,
        "score_breakdown": {
            "skills_score": skills_score,
            "experience_score": exp_score,
            "education_score": edu_score,
        },
    }


# ---------------------------------------------------------------------------
# Event-Driven Pipeline: S3 Event -> SQS Message -> Extract & Score -> DynamoDB
# ---------------------------------------------------------------------------
def send_high_score_alert(candidate, job_title):
    """Publish SNS alert (without private PII) when a candidate meets the threshold."""
    if not SNS_TOPIC_ARN:
        return
    try:
        message = (
            f"SmartResumeScreener Alert: Strong Candidate Match!\n\n"
            f"Candidate ID: {candidate.get('candidate_id')}\n"
            f"Job Opening: {job_title} ({candidate.get('job_id')})\n"
            f"Department: {candidate.get('department')}\n"
            f"Score: {candidate.get('score')}/100\n"
            f"Experience: {candidate.get('experience_years')} yrs\n"
            f"Education: {candidate.get('education')}\n"
            f"Matched Skills: {', '.join(candidate.get('matched_skills', []))}\n\n"
            f"Sign in to the HR portal to review candidate details per your role permissions."
        )
        sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[SmartResumeScreener] High Match ({candidate.get('score')}/100) - {candidate.get('candidate_id')}",
            Message=message,
        )
        logger.info("Sent SNS alert for candidate %s", candidate.get("candidate_id"))
    except (ClientError, BotoCoreError) as exc:
        logger.warning("SNS alert skipped/failed: %s", exc)


def find_candidate_by_s3_key(s3_key):
    """Locate existing candidate record matching the S3 object key."""
    resp = candidates_table.scan(FilterExpression=Attr("s3_key").eq(s3_key))
    items = resp.get("Items", [])
    return from_ddb_item(items[0]) if items else None


def process_s3_resume(bucket, s3_key):
    """Extract resume text from S3, build profile, score against job, save to DynamoDB."""
    if not s3_key.startswith("resumes/"):
        logger.info("Ignoring non-resume S3 object: %s", s3_key)
        return

    filename = s3_key.rsplit("/", 1)[-1]
    parts = s3_key.split("/")
    inferred_job_id = parts[1] if len(parts) >= 3 else "JOB-101"

    existing = find_candidate_by_s3_key(s3_key)
    candidate_id = existing["candidate_id"] if existing else f"CAND-{uuid.uuid4().hex[:8].upper()}"
    job_id = existing.get("job_id", inferred_job_id) if existing else inferred_job_id
    uploaded_by = existing.get("uploaded_by", "s3-direct-event") if existing else "s3-direct-event"
    created_at = existing.get("created_at", utc_now_iso()) if existing else utc_now_iso()

    job_resp = jobs_table.get_item(Key={"job_id": job_id})
    job_data = from_ddb_item(job_resp["Item"]) if "Item" in job_resp else {
        "job_id": job_id,
        "title": "General Opening",
        "department": "Engineering",
        "required_skills": ["python", "aws", "sql"],
        "min_experience_years": 1,
        "min_education": "Bachelor",
    }

    try:
        raw_text, file_format = extract_resume_text(bucket, s3_key)
        profile = extract_candidate_profile(raw_text, job_data, filename)
        scoring = score_candidate(profile, job_data)

        record = {
            "candidate_id": candidate_id,
            "job_id": job_id,
            "job_title": job_data.get("title", job_id),
            "department": job_data.get("department", "Engineering"),
            "filename": filename.split("__", 1)[-1],
            "s3_key": s3_key,
            "file_format": file_format,
            "status": "PROCESSED",
            "name": profile["name"],
            "email": profile["email"],
            "phone": profile["phone"],
            "skills": profile["skills"],
            "matched_skills": scoring["matched_skills"],
            "missing_skills": scoring["missing_skills"],
            "experience_years": profile["experience_years"],
            "education": profile["education"],
            "score": scoring["score"],
            "score_breakdown": scoring["score_breakdown"],
            "uploaded_by": uploaded_by,
            "error_message": "",
            "created_at": created_at,
            "updated_at": utc_now_iso(),
        }
        candidates_table.put_item(Item=to_ddb_item(record))
        logger.info("Processed %s (%s) -> Score %.1f", candidate_id, record["name"], record["score"])

        if record["score"] >= ALERT_SCORE_THRESHOLD:
            send_high_score_alert(record, record["job_title"])

    except Exception as exc:
        logger.exception("Failed processing S3 resume %s: %s", s3_key, exc)
        failed_record = existing or {
            "candidate_id": candidate_id,
            "job_id": job_id,
            "job_title": job_data.get("title", job_id),
            "department": job_data.get("department", "Engineering"),
            "filename": filename.split("__", 1)[-1],
            "s3_key": s3_key,
            "file_format": s3_key.rsplit(".", 1)[-1].upper() if "." in s3_key else "UNKNOWN",
            "name": filename.split("__", 1)[-1],
            "email": "Not Found",
            "phone": "Not Found",
            "skills": [],
            "matched_skills": [],
            "missing_skills": [],
            "experience_years": 0,
            "education": "None",
            "score": 0,
            "score_breakdown": {"skills_score": 0, "experience_score": 0, "education_score": 0},
            "uploaded_by": uploaded_by,
            "created_at": created_at,
        }
        failed_record["status"] = "FAILED"
        failed_record["error_message"] = str(exc)[:300]
        failed_record["updated_at"] = utc_now_iso()
        candidates_table.put_item(Item=to_ddb_item(failed_record))


def sqs_worker_loop():
    """Background worker polling SQS for S3 ObjectCreated resume upload events."""
    logger.info("SQS event-driven worker started on queue: %s", SQS_QUEUE_URL)
    while True:
        try:
            resp = sqs_client.receive_message(
                QueueUrl=SQS_QUEUE_URL,
                MaxNumberOfMessages=5,
                WaitTimeSeconds=10,
            )
            messages = resp.get("Messages", [])
            for msg in messages:
                receipt_handle = msg["ReceiptHandle"]
                try:
                    body = json.loads(msg["Body"])
                    # Handle SNS-wrapped S3 events if SNS sits between S3 and SQS
                    if "Message" in body and isinstance(body["Message"], str):
                        body = json.loads(body["Message"])

                    if body.get("Event") == "s3:TestEvent":
                        sqs_client.delete_message(QueueUrl=SQS_QUEUE_URL, ReceiptHandle=receipt_handle)
                        continue

                    for record in body.get("Records", []):
                        bucket = record["s3"]["bucket"]["name"]
                        raw_key = record["s3"]["object"]["key"]
                        s3_key = urllib.parse.unquote_plus(raw_key)
                        process_s3_resume(bucket, s3_key)

                    sqs_client.delete_message(QueueUrl=SQS_QUEUE_URL, ReceiptHandle=receipt_handle)
                except Exception as msg_exc:
                    logger.exception("Error handling SQS message: %s", msg_exc)
                    # Remove malformed message to prevent infinite retry poison pill
                    sqs_client.delete_message(QueueUrl=SQS_QUEUE_URL, ReceiptHandle=receipt_handle)
        except Exception as loop_exc:
            logger.warning("SQS polling error (retrying in 5s): %s", loop_exc)
            time.sleep(5)


def start_background_worker():
    """Start SQS consumer thread once per application process."""
    global worker_started
    with worker_lock:
        if worker_started:
            return
        ensure_seed_data()
        if SQS_QUEUE_URL:
            thread = threading.Thread(target=sqs_worker_loop, daemon=True)
            thread.start()
            worker_started = True
        else:
            logger.warning("SQS_QUEUE_URL is not set; event-driven SQS worker is inactive.")


# ---------------------------------------------------------------------------
# Web Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    """Render public landing page explaining the automated screening pipeline."""
    return render_template("index.html", user=get_current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate HR team members against DynamoDB SRS_Users table."""
    if get_current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.", "danger")
            return render_template("login.html")

        try:
            resp = users_table.get_item(Key={"username": username})
            user_item = from_ddb_item(resp["Item"]) if "Item" in resp else None
        except (ClientError, BotoCoreError) as exc:
            flash(f"AWS DynamoDB error during sign in: {exc}", "danger")
            return render_template("login.html")

        if user_item and check_password_hash(user_item["password_hash"], password):
            session["user"] = {
                "username": user_item["username"],
                "role": user_item["role"],
                "full_name": user_item.get("full_name", user_item["username"]),
                "assigned_department": user_item.get("assigned_department", "All"),
            }
            flash(f"Welcome back, {session['user']['full_name']}!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    """Clear user session and return to login page."""
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("login"))


def build_dashboard_stats(candidates):
    """Calculate dashboard summary metrics for visible candidates."""
    total = len(candidates)
    processed = sum(1 for c in candidates if c.get("status") in {"PROCESSED", "SHORTLISTED", "REJECTED"})
    shortlisted = sum(1 for c in candidates if c.get("status") == "SHORTLISTED")
    queued = sum(1 for c in candidates if c.get("status") == "QUEUED")
    scored = [float(c.get("score", 0)) for c in candidates if c.get("status") != "QUEUED"]
    avg_score = round(sum(scored) / len(scored), 1) if scored else 0.0
    return {
        "total": total,
        "processed": processed,
        "shortlisted": shortlisted,
        "queued": queued,
        "avg_score": avg_score,
    }


@app.route("/dashboard")
@login_required
def dashboard():
    """Render role-based HR screening dashboard."""
    user = get_current_user()
    try:
        jobs = scan_all(jobs_table)
        all_candidates = scan_all(candidates_table)
        users_list = scan_all(users_table) if user["role"] == "Admin" else []
    except (ClientError, BotoCoreError) as exc:
        flash(f"Failed to load data from DynamoDB: {exc}", "danger")
        jobs, all_candidates, users_list = [], [], []

    visible_candidates = filter_and_mask_candidates(all_candidates, user)
    stats = build_dashboard_stats(visible_candidates)

    jobs.sort(key=lambda j: j.get("job_id", ""))
    return render_template(
        "dashboard.html",
        user=user,
        jobs=jobs,
        candidates=visible_candidates,
        users_list=users_list,
        stats=stats,
        s3_configured=bool(S3_BUCKET_NAME),
        sqs_configured=bool(SQS_QUEUE_URL),
        sns_configured=bool(SNS_TOPIC_ARN),
    )


@app.route("/api/candidates")
@login_required
def api_candidates():
    """Return role-filtered candidate list as JSON for live queue auto-refresh."""
    user = get_current_user()
    try:
        all_candidates = scan_all(candidates_table)
        visible = filter_and_mask_candidates(all_candidates, user)
        return jsonify({
            "candidates": visible,
            "stats": build_dashboard_stats(visible),
        })
    except (ClientError, BotoCoreError) as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/upload", methods=["POST"])
@roles_required("Admin", "Recruiter")
def upload_resumes():
    """Upload one or more resumes to S3 so S3->SQS triggers automated screening."""
    if not S3_BUCKET_NAME:
        flash("S3_BUCKET_NAME environment variable is not configured.", "danger")
        return redirect(url_for("dashboard"))

    job_id = request.form.get("job_id", "").strip()
    files = request.files.getlist("resumes")

    if not job_id:
        flash("Please select a job opening.", "danger")
        return redirect(url_for("dashboard"))

    valid_files = [f for f in files if f and f.filename]
    if not valid_files:
        flash("Please select at least one PDF, DOCX, or TXT resume file.", "warning")
        return redirect(url_for("dashboard"))

    job_resp = jobs_table.get_item(Key={"job_id": job_id})
    if "Item" not in job_resp:
        flash("Selected job opening was not found.", "danger")
        return redirect(url_for("dashboard"))
    job_data = from_ddb_item(job_resp["Item"])

    user = get_current_user()
    uploaded_count = 0
    rejected_names = []

    for file_storage in valid_files:
        safe_name = secure_filename(file_storage.filename)
        if not safe_name or not allowed_file(safe_name):
            rejected_names.append(file_storage.filename)
            continue

        candidate_id = f"CAND-{uuid.uuid4().hex[:8].upper()}"
        s3_key = f"resumes/{job_id}/{candidate_id}__{safe_name}"
        file_ext = safe_name.rsplit(".", 1)[1].upper()

        # Save initial QUEUED record so user sees intake immediately while SQS processes
        queued_item = {
            "candidate_id": candidate_id,
            "job_id": job_id,
            "job_title": job_data.get("title", job_id),
            "department": job_data.get("department", "Engineering"),
            "filename": safe_name,
            "s3_key": s3_key,
            "file_format": file_ext,
            "status": "QUEUED",
            "name": safe_name.rsplit(".", 1)[0].replace("_", " ").title(),
            "email": "Processing...",
            "phone": "Processing...",
            "skills": [],
            "matched_skills": [],
            "missing_skills": [],
            "experience_years": 0,
            "education": "Pending",
            "score": 0,
            "score_breakdown": {"skills_score": 0, "experience_score": 0, "education_score": 0},
            "uploaded_by": user["username"],
            "error_message": "",
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
        }

        try:
            candidates_table.put_item(Item=to_ddb_item(queued_item))
            s3_client.upload_fileobj(
                file_storage,
                S3_BUCKET_NAME,
                s3_key,
                ExtraArgs={"ContentType": file_storage.mimetype or "application/octet-stream"},
            )
            uploaded_count += 1
        except (ClientError, BotoCoreError) as exc:
            queued_item["status"] = "FAILED"
            queued_item["error_message"] = str(exc)[:300]
            queued_item["updated_at"] = utc_now_iso()
            try:
                candidates_table.put_item(Item=to_ddb_item(queued_item))
            except (ClientError, BotoCoreError):
                pass
            flash(f"Upload failed for {safe_name}: {exc}", "danger")

    if uploaded_count:
        flash(
            f"Uploaded {uploaded_count} resume(s) to Amazon S3. "
            "Event-driven SQS + Textract pipeline is extracting and scoring profiles.",
            "success",
        )
    if rejected_names:
        flash(
            f"Skipped unsupported file(s): {', '.join(rejected_names)} (Allowed: PDF, DOCX, TXT).",
            "warning",
        )

    return redirect(url_for("dashboard"))


@app.route("/jobs", methods=["POST"])
@roles_required("Admin", "Recruiter")
def create_job():
    """Create a new job opening with consistent scoring criteria."""
    title = request.form.get("title", "").strip()
    department = request.form.get("department", "").strip() or "Engineering"
    skills_raw = request.form.get("required_skills", "").strip()
    min_exp_raw = request.form.get("min_experience_years", "0").strip()
    min_education = request.form.get("min_education", "Bachelor").strip()

    if not title or not skills_raw:
        flash("Job title and required skills are mandatory.", "danger")
        return redirect(url_for("dashboard"))

    try:
        min_exp = max(0.0, float(min_exp_raw or 0))
    except ValueError:
        min_exp = 0.0

    required_skills = [s.strip().lower() for s in skills_raw.split(",") if s.strip()]
    job_id = f"JOB-{uuid.uuid4().hex[:5].upper()}"
    user = get_current_user()

    job_item = {
        "job_id": job_id,
        "title": title,
        "department": department,
        "required_skills": required_skills,
        "min_experience_years": min_exp,
        "min_education": min_education if min_education in EDUCATION_RANKS else "Bachelor",
        "created_by": user["username"],
        "created_at": utc_now_iso(),
    }

    try:
        existing_jobs = scan_all(jobs_table)
        duplicate = any(
            j.get("title", "").strip().lower() == title.lower()
            and j.get("department", "").strip().lower() == department.lower()
            for j in existing_jobs
        )
        if duplicate:
            flash(f"A job opening for '{title}' in '{department}' already exists.", "warning")
            return redirect(url_for("dashboard"))

        jobs_table.put_item(
            Item=to_ddb_item(job_item),
            ConditionExpression="attribute_not_exists(job_id)",
        )
        flash(f"Created job opening {job_id}: {title}.", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Failed to create job in DynamoDB: {exc}", "danger")

    return redirect(url_for("dashboard"))


@app.route("/candidates/<candidate_id>/status", methods=["POST"])
@login_required
def update_candidate_status(candidate_id):
    """Update screening decision (SHORTLISTED / REJECTED / PROCESSED) with RBAC checks."""
    new_status = request.form.get("status", "").strip().upper()
    if new_status not in {"SHORTLISTED", "REJECTED", "PROCESSED"}:
        flash("Invalid status value.", "danger")
        return redirect(url_for("dashboard"))

    user = get_current_user()
    try:
        resp = candidates_table.get_item(Key={"candidate_id": candidate_id})
        if "Item" not in resp:
            flash("Candidate record not found.", "danger")
            return redirect(url_for("dashboard"))
        candidate = from_ddb_item(resp["Item"])

        # Enforce department access for non-Admin users
        dept = user.get("assigned_department", "All")
        if user["role"] != "Admin" and dept != "All" and candidate.get("department") != dept:
            flash("403 Forbidden: You cannot modify candidates outside your department.", "danger")
            return redirect(url_for("dashboard"))

        candidates_table.update_item(
            Key={"candidate_id": candidate_id},
            UpdateExpression="SET #st = :s, updated_at = :u, reviewed_by = :r",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":s": new_status,
                ":u": utc_now_iso(),
                ":r": user["username"],
            },
        )
        flash(f"Updated {candidate.get('name', candidate_id)} to {new_status}.", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Failed to update status: {exc}", "danger")

    return redirect(url_for("dashboard"))


@app.route("/users", methods=["POST"])
@roles_required("Admin")
def create_user():
    """Allow Admin to add new HR team users with role and department scope."""
    username = request.form.get("username", "").strip().lower()
    full_name = request.form.get("full_name", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "Reviewer").strip()
    department = request.form.get("assigned_department", "Engineering").strip() or "Engineering"

    if not username or not password or not full_name or role not in VALID_ROLES:
        flash("Please fill all user fields with a valid role.", "danger")
        return redirect(url_for("dashboard"))

    try:
        existing = users_table.get_item(Key={"username": username}).get("Item")
        if existing:
            flash(f"Username '{username}' already exists.", "warning")
            return redirect(url_for("dashboard"))

        user_item = {
            "username": username,
            "password_hash": generate_password_hash(password),
            "role": role,
            "full_name": full_name,
            "assigned_department": "All" if role == "Admin" else department,
            "created_at": utc_now_iso(),
        }
        users_table.put_item(
            Item=to_ddb_item(user_item),
            ConditionExpression="attribute_not_exists(username)",
        )
        flash(f"Created {role} account '{username}' ({department}).", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Failed to create user: {exc}", "danger")

    return redirect(url_for("dashboard"))


@app.route("/export-report")
@roles_required("Admin")
def export_report():
    """Generate downloadable CSV screening report for Admins and archive copy to S3."""
    job_filter = request.args.get("job_id", "").strip()
    status_filter = request.args.get("status", "").strip().upper()

    try:
        candidates = scan_all(candidates_table)
    except (ClientError, BotoCoreError) as exc:
        flash(f"Failed to export report from DynamoDB: {exc}", "danger")
        return redirect(url_for("dashboard"))

    if job_filter:
        candidates = [c for c in candidates if c.get("job_id") == job_filter]
    if status_filter:
        candidates = [c for c in candidates if c.get("status") == status_filter]

    candidates.sort(key=lambda c: c.get("score", 0), reverse=True)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Candidate ID",
        "Name",
        "Email",
        "Phone",
        "Job ID",
        "Job Title",
        "Department",
        "File Format",
        "Score (0-100)",
        "Skills Score (60)",
        "Experience Score (25)",
        "Education Score (15)",
        "Experience (Years)",
        "Education",
        "Matched Skills",
        "Missing Skills",
        "Status",
        "Uploaded By",
        "Updated At",
    ])

    for c in candidates:
        bd = c.get("score_breakdown", {})
        writer.writerow([
            c.get("candidate_id", ""),
            c.get("name", ""),
            c.get("email", ""),
            c.get("phone", ""),
            c.get("job_id", ""),
            c.get("job_title", ""),
            c.get("department", ""),
            c.get("file_format", ""),
            c.get("score", 0),
            bd.get("skills_score", 0),
            bd.get("experience_score", 0),
            bd.get("education_score", 0),
            c.get("experience_years", 0),
            c.get("education", ""),
            ", ".join(c.get("matched_skills", [])),
            ", ".join(c.get("missing_skills", [])),
            c.get("status", ""),
            c.get("uploaded_by", ""),
            c.get("updated_at", ""),
        ])

    csv_content = output.getvalue()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_filename = f"candidate_screening_report_{timestamp}.csv"

    # Archive exported report to S3 for auditability
    if S3_BUCKET_NAME:
        try:
            s3_client.put_object(
                Bucket=S3_BUCKET_NAME,
                Key=f"reports/{report_filename}",
                Body=csv_content.encode("utf-8"),
                ContentType="text/csv",
            )
        except (ClientError, BotoCoreError) as exc:
            logger.warning("Could not archive CSV report to S3: %s", exc)

    return Response(
        csv_content,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={report_filename}"},
    )


@app.route("/health")
def health():
    """Health check endpoint for EC2 verification."""
    return jsonify({
        "status": "ok",
        "aws_region": AWS_REGION,
        "s3_configured": bool(S3_BUCKET_NAME),
        "sqs_worker_active": worker_started,
    })


# Start SQS background listener when module loads under Gunicorn or Flask
start_background_worker()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)

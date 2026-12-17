# SmartResumeScreener

An automated, event-driven resume screening web application built with **Python**, **Flask**, and **AWS (via Boto3)**.

## Problem Statement & Features

HR teams receive hundreds of resumes in PDF, Word (`.docx`), and plain text (`.txt`) formats. Manual screening is slow, inconsistent, and risks exposing candidate contact details to unauthorized viewers.

**SmartResumeScreener** automates the full intake-to-shortlist workflow:
1. **Multi-Format Automated Intake**: Upload `.pdf`, `.docx`, and `.txt` resumes to **Amazon S3**.
2. **Event-Driven Pipeline**: S3 `ObjectCreated` events trigger **Amazon SQS** messages processed asynchronously by the background worker.
3. **Structured Profile Extraction**: Uses **Amazon Textract** for PDF resumes and `python-docx`/UTF-8 parsing for `.docx` and `.txt` files to extract candidate name, email, phone, skills, experience years, and education level.
4. **Consistent Scoring Engine (0–100)**:
   - Skills Match: **60 points**
   - Experience Match: **25 points**
   - Education Match: **15 points**
5. **Role-Based Access Control (RBAC) & Security**:
   - **Admin**: Full access to all departments, user creation, and CSV report export (archived to S3).
   - **Recruiter**: Upload resumes, create jobs, and manage candidates in their assigned department.
   - **Reviewer**: Blind screening in their assigned department with candidate email and phone numbers masked.
   - Includes Werkzeug password hashing, Flask session cookies, server-side role/department checks, and per-session CSRF token validation on all `POST` forms.
6. **Automated Alerts**: Publishes an **Amazon SNS** email notification (without broadcasting private candidate PII) to a confirmed test HR email via a shared topic when a candidate meets `ALERT_SCORE_THRESHOLD` (default `75`).

---

## AWS Services Used

| AWS Service | Purpose in Project |
|---|---|
| **Amazon EC2** | Hosts the Python/Flask web application (Gunicorn) and SQS background worker |
| **Amazon S3** | Stores uploaded resumes (`resumes/`) and archived CSV reports (`reports/`) |
| **Amazon SQS** | Buffers S3 upload events (`s3:ObjectCreated:*`) for decoupled processing |
| **Amazon Textract** | Extracts text lines from single- and multi-page PDF resumes in S3 |
| **Amazon DynamoDB** | Stores HR users (`SRS_Users`), job openings (`SRS_Jobs`), and candidate profiles (`SRS_Candidates`) |
| **Amazon SNS** | Sends shared-topic email alerts to a confirmed HR email when a candidate scores 75+ |
| **AWS IAM** | Provides credential-free access from EC2 using an IAM Instance Profile Role |

### DynamoDB Tables & Required Attributes

- **`SRS_Users`** (Partition Key: `username` [String]): `password_hash`, `role`, `full_name`, `assigned_department`, `created_at`
- **`SRS_Jobs`** (Partition Key: `job_id` [String]): `title`, `department`, `required_skills`, `min_experience_years`, `min_education`, `created_by`, `created_at`
- **`SRS_Candidates`** (Partition Key: `candidate_id` [String]): `job_id`, `job_title`, `department`, `filename`, `s3_key`, `file_format`, `status`, `name`, `email`, `phone`, `skills`, `matched_skills`, `missing_skills`, `experience_years`, `education`, `score`, `score_breakdown`, `uploaded_by`, `created_at`, `updated_at`

---

## Project Structure

```text
SmartResumeScreener/
├── templates/
│   ├── index.html
│   ├── login.html
│   └── dashboard.html
├── app.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Environment Variables

Create a `.env` file on the EC2 instance (never commit `.env` to GitHub):

```env
FLASK_SECRET_KEY=replace-with-a-random-secret-key
AWS_REGION=us-east-1
S3_BUCKET_NAME=smart-resume-screener-yourname-2026
SQS_QUEUE_URL=https://sqs.us-east-1.amazonaws.com/123456789012/SmartResumeQueue
SNS_TOPIC_ARN=arn:aws:sns:us-east-1:123456789012:SmartResumeAlerts
DDB_USERS_TABLE=SRS_Users
DDB_JOBS_TABLE=SRS_Jobs
DDB_CANDIDATES_TABLE=SRS_Candidates
ALERT_SCORE_THRESHOLD=75
PORT=8000
```

---

## Starter RBAC Demo Accounts

On first run (once DynamoDB tables exist), `app.py` seeds three starter synthetic accounts:

| Role | Username | Password | Scope |
|---|---|---|---|
| **Admin** | `admin` | `Admin@123` | All departments, User management, CSV Export |
| **Recruiter** | `recruiter` | `Recruiter@123` | Engineering department, Upload & Shortlist |
| **Reviewer** | `reviewer` | `Reviewer@123` | Engineering department, Email/Phone masked |

---

## Quick Run (On EC2 with IAM Role Attached)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
set -a; source .env; set +a
gunicorn -w 1 --threads 4 --bind 0.0.0.0:8000 app:app
```

Open `http://<EC2_PUBLIC_IP>:8000` in your browser (lab HTTP only; production deployments require HTTPS). Press `Ctrl + C` in the terminal to stop the server. For full step-by-step AWS setup instructions, see `SmartResumeScreener_Project_Guide.pdf`.

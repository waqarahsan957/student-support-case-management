"""Fixed lists used across the app.

Keeping them in ONE place means the web forms, the validation code and the
database CHECK constraints can never disagree with each other.
"""

ROLES = ("student", "officer", "admin")

CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")

STATUSES = ("New", "In Progress", "Awaiting Student", "Closed")

# Evidence upload rules (allow-list approach: anything not listed is rejected)
ALLOWED_EXTENSIONS = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
}
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB per file
MAX_FILES_PER_CASE = 10

# Length limits (stop huge inputs and keep the database tidy)
MAX_SUBJECT = 120
MAX_DESCRIPTION = 4000
MAX_MESSAGE = 2000
MAX_NOTE = 2000

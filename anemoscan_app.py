import hashlib
import io
import os
import re
import secrets
import time
import warnings
from datetime import datetime, timedelta, timezone
from functools import wraps
from uuid import UUID, uuid4

import click
import cloudinary
import cloudinary.uploader
import cloudinary.utils
import requests
from cloudinary.exceptions import Error as CloudinaryError
from flask import Flask, Response, abort, g, jsonify, request
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from PIL import Image, ImageOps, UnidentifiedImageError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

DATABASE_ENGINE_OPTIONS = {"pool_pre_ping": True, "pool_recycle": 280}
WEB_ORIGINS = os.getenv("WEB_ORIGINS", "http://localhost:5173")

cloudinary.config(secure=True)
for cloudinary_field, variable_name in (
    ("cloud_name", "CLOUDINARY_CLOUD_NAME"),
    ("api_key", "CLOUDINARY_API_KEY"),
    ("api_secret", "CLOUDINARY_API_SECRET"),
):
    value = os.getenv(variable_name)
    if value:
        cloudinary.config(**{cloudinary_field: value})


def database_connection_url(override=None):
    url = (override or os.getenv("DATABASE_URL") or os.getenv("MYSQL_URL") or "").strip()
    if not url:
        raise RuntimeError("Set MYSQL_URL or DATABASE_URL on the AnemoScan Railway service.")
    if url.startswith("mysql://"):
        return "mysql+pymysql://" + url.removeprefix("mysql://")
    return url

db = SQLAlchemy()
Image.MAX_IMAGE_PIXELS = 32_000_000
PHOTO_LIMIT = 12 * 1024 * 1024
PHOTO_STATUSES = {
    "acceptable", "blurry", "poor_lighting", "wrong_area",
    "uncertain", "unavailable", "skipped",
}



PAIR_QUALITY_STATUSES = {"ok", "blur", "light", "framing", "uncertain"}


def valid_photo_status(value):
    if value in PHOTO_STATUSES:
        return True
    parts = value.split(":")
    if len(parts) == 6 and parts[0] == "r":
        _, nail, eye, label, score, guidance = parts
        if nail not in {"o", "b", "l", "f", "u"} or eye not in {"o", "b", "l", "f", "u"}:
            return False
        if label != "x" and (label not in {"a", "z"} or (nail, eye) != ("o", "o")):
            return False
        return (re.fullmatch(r"-|100|[0-9]{1,2}", score) is not None
                and guidance in {"h", "s", "f", "m", "-"})
    if len(parts) not in (3, 4) or parts[0] != "pair":
        return False
    if not all(label in PAIR_QUALITY_STATUSES for label in parts[1:3]):
        return False
    if len(parts) == 3 or parts[3] in {"u", "x"}:
        return True
    return parts[1:3] == ["ok", "ok"] and parts[3] in {"p", "n", "a", "z"}


class PhotoStorageError(Exception):
    """The configured storage provider could not complete a request."""


def cloudinary_configured():
    config = cloudinary.config()
    return bool(config.cloud_name and config.api_key and config.api_secret)


def upload_photo(public_id, photo):
    try:
        asset = cloudinary.uploader.upload(
            io.BytesIO(photo),
            public_id=public_id,
            resource_type="image",
            type="authenticated",
            overwrite=False,
            backup=False,
            timeout=12,
        )
        if (asset.get("public_id") != public_id or asset.get("type") != "authenticated"
                or asset.get("format") != "jpg"):
            raise PhotoStorageError("Cloudinary did not confirm an authenticated JPEG.")
    except (CloudinaryError, OSError) as error:
        raise PhotoStorageError("Cloudinary upload failed.") from error


def download_photo(public_id):
    url = cloudinary.utils.private_download_url(
        public_id,
        "jpg",
        resource_type="image",
        type="authenticated",
        secure=True,
        expires_at=int(time.time()) + 60,
    )
    try:
        with requests.get(url, timeout=(4, 12), allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                raise PhotoStorageError(f"Cloudinary returned HTTP {response.status_code}.")
            if response.headers.get("Content-Type", "").split(";")[0] not in ("image/jpeg", "application/octet-stream"):
                raise PhotoStorageError("Cloudinary did not return a JPEG.")
            photo = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                photo.extend(chunk)
                if len(photo) > 4 * 1024 * 1024:
                    raise PhotoStorageError("Cloudinary returned an oversized photo.")
            if not photo.startswith(b"\xff\xd8"):
                raise PhotoStorageError("Cloudinary did not return a valid JPEG header.")
            return bytes(photo)
    except requests.RequestException as error:
        raise PhotoStorageError("Cloudinary download failed.") from error


def delete_photo(public_id):
    try:
        result = cloudinary.uploader.destroy(
            public_id,
            resource_type="image",
            type="authenticated",
            invalidate=True,
            timeout=8,
        )
        if result.get("result") not in ("ok", "not found"):
            raise PhotoStorageError("Cloudinary did not confirm deletion.")
    except (CloudinaryError, OSError) as error:
        raise PhotoStorageError("Cloudinary deletion failed.") from error


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(254), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)

    def public(self):
        return {"id": self.id, "name": self.name, "email": self.email}


class ActiveSession(db.Model):
    __tablename__ = "active_sessions"
    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)


class Scan(db.Model):
    __tablename__ = "scans"
    __table_args__ = (
        db.UniqueConstraint("user_id", "submission_id", name="unique_submission"),
        db.Index("user_history", "user_id", "id"),
    )
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    submission_id = db.Column(db.String(36), nullable=False)
    scan_type = db.Column(db.String(20), nullable=False)
    age = db.Column(db.Integer, nullable=False)
    gender = db.Column(db.String(50), nullable=False)
    symptoms = db.Column(db.String(1000), nullable=False)
    notes = db.Column(db.String(1000), nullable=False)
    quality_status = db.Column(db.String(30), nullable=False)
    classification = db.Column(db.String(30))
    confidence = db.Column(db.Float)
    photo_public_id = db.Column(db.String(180))
    secondary_photo_public_id = db.Column(db.String(180))
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    def public(self):
        return {
            "id": self.id, "type": self.scan_type,
            "has_photo": self.photo_public_id is not None,
            "has_secondary_photo": self.secondary_photo_public_id is not None,
            "created_at": self.created_at.isoformat() + "Z",
            "age": self.age, "gender": self.gender,
            "symptoms": self.symptoms, "notes": self.notes,
            "quality_status": self.quality_status,
            "classification": self.classification, "confidence": self.confidence,

        }


class PhotoCleanup(db.Model):
    __tablename__ = "photo_cleanup"
    public_id = db.Column(db.String(180), primary_key=True)
    ready_at = db.Column(db.DateTime, nullable=False, index=True)


def process_photo_cleanup(public_ids):
    removed = 0
    for public_id in public_ids:
        try:
            delete_photo(public_id)
        except PhotoStorageError:
            continue
        db.session.execute(db.delete(PhotoCleanup).where(PhotoCleanup.public_id == public_id))
        db.session.commit()
        removed += 1
    return removed


def require_user(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            abort(401, "Sign in to continue.")
        digest = hashlib.sha256(token.encode()).hexdigest()
        session = db.session.get(ActiveSession, digest)
        if session is None or session.expires_at <= utc_now():
            abort(401, "Your session expired. Sign in again.")
        user = db.session.get(User, session.user_id)
        if user is None:
            abort(401, "Sign in to continue.")
        g.user = user
        g.session = session
        return view(*args, **kwargs)
    return wrapped


def open_session(user):
    token = secrets.token_urlsafe(32)
    db.session.add(ActiveSession(
        user_id=user.id,
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=utc_now() + timedelta(days=1),
    ))
    db.session.commit()
    return {"token": token, "user": user.public()}


def text_field(data, key, maximum, required=True):
    value = data.get(key, "")
    if not isinstance(value, str):
        abort(400, f"{key} must be text.")
    value = value.strip()
    if len(value) > maximum or (required and not value):
        abort(400, f"Enter a valid {key}.")
    return value


def json_body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Send a JSON object.")
    return data


def account_fields(data):
    name = text_field(data, "name", 120)
    email = text_field(data, "email", 254).lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        abort(400, "Enter a valid email address.")
    return name, email


def normalize_photo(upload):
    if upload is None:
        abort(400, "Choose a photo.")
    data = upload.read(PHOTO_LIMIT + 1)
    if len(data) > PHOTO_LIMIT:
        abort(413, "Choose a photo no larger than 12 MB.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=("JPEG", "PNG", "WEBP")) as original:
                if min(original.size) < 224 or getattr(original, "is_animated", False):
                    abort(400, "Choose a still image at least 224 × 224 pixels.")
                image = ImageOps.exif_transpose(original).convert("RGB")
                image.thumbnail((1024, 1024))
                output = io.BytesIO()
                image.save(output, "JPEG", quality=85)
                return output.getvalue()
    except (OSError, ValueError, UnidentifiedImageError,
            Image.DecompressionBombError, Image.DecompressionBombWarning):
        abort(400, "Choose a valid JPG, PNG, or WebP photo.")


def create_app(database_url=None):
    app = Flask(__name__)
    app.config.update(
        SQLALCHEMY_DATABASE_URI=database_connection_url(database_url),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SQLALCHEMY_ENGINE_OPTIONS=DATABASE_ENGINE_OPTIONS,
        MAX_CONTENT_LENGTH=2 * PHOTO_LIMIT + 256 * 1024,
    )
    db.init_app(app)
    origins = [item.strip() for item in WEB_ORIGINS.split(",") if item.strip()]
    if origins:
        CORS(app, origins=origins, allow_headers=["Authorization", "Content-Type"])

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    @app.after_request
    def no_cache(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.cli.command("cleanup-photos")
    @click.option("--limit", type=click.IntRange(1, 500), default=100)
    def cleanup_photos(limit):
        if not cloudinary_configured():
            raise click.ClickException("Set the Cloudinary variables before running cleanup.")
        public_ids = db.session.scalars(
            db.select(PhotoCleanup.public_id)
            .where(PhotoCleanup.ready_at <= utc_now())
            .order_by(PhotoCleanup.ready_at)
            .limit(limit)
        ).all()
        db.session.rollback()
        removed = process_photo_cleanup(public_ids)
        click.echo(f"Deleted {removed} of {len(public_ids)} queued photos.")
        if removed != len(public_ids):
            raise click.ClickException("Some photos are still queued. Retry cleanup.")

    @app.get("/health")
    def health():
        try:
            db.session.execute(text("SELECT 1"))
        except SQLAlchemyError:
            db.session.rollback()
            app.logger.warning("Database health check failed.")
            return {"status": "database_unavailable"}, 503
        return {"status": "ok", "cloudinary_configured": cloudinary_configured()}

    @app.post("/signup")
    def signup():
        data = json_body()
        name, email = account_fields(data)
        password = data.get("password")
        if not isinstance(password, str) or not 8 <= len(password) <= 128 or not password.strip():
            abort(400, "Password must contain 8 to 128 characters.")
        user = User(name=name, email=email, password_hash=generate_password_hash(password))
        db.session.add(user)
        try:
            db.session.flush()
            return open_session(user), 201
        except IntegrityError:
            db.session.rollback()
            abort(409, "An account already uses that email.")

    @app.post("/login")
    def login():
        data = json_body()
        email = text_field(data, "email", 254).lower()
        password = data.get("password")
        if not isinstance(password, str) or not 1 <= len(password) <= 128:
            abort(400, "Enter your password.")
        user = db.session.scalar(db.select(User).filter_by(email=email))
        if user is None or not check_password_hash(user.password_hash, password):
            abort(401, "Email or password is incorrect.")
        db.session.execute(db.delete(ActiveSession).where(
            ActiveSession.user_id == user.id, ActiveSession.expires_at <= utc_now()
        ))
        return open_session(user)

    @app.post("/logout")
    @require_user
    def logout():
        db.session.delete(g.session)
        db.session.commit()
        return {"ok": True}

    @app.get("/profile")
    @require_user
    def profile():
        return g.user.public()

    @app.put("/profile")
    @require_user
    def update_profile():
        g.user.name, g.user.email = account_fields(json_body())
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            abort(409, "An account already uses that email.")
        return g.user.public()

    @app.get("/scans")
    @require_user
    def list_scans():
        scans = db.session.scalars(db.select(Scan)
            .filter_by(user_id=g.user.id).order_by(Scan.id.desc())).all()
        return {"scans": [scan.public() for scan in scans]}

    @app.get("/scans/<int:scan_id>/photo")
    @require_user
    def scan_photo(scan_id):
        scan = db.session.scalar(db.select(Scan).filter_by(id=scan_id, user_id=g.user.id))
        if scan is None:
            abort(404, "No photo is available for this scan.")
        requested_type = request.args.get("type", scan.scan_type)
        if requested_type not in ("nailBed", "conjunctiva"):
            abort(400, "Choose Nail Bed or Conjunctiva.")
        public_id = (scan.photo_public_id if requested_type == scan.scan_type
                     else scan.secondary_photo_public_id)
        if public_id is None:
            abort(404, "This photo was not saved for this scan.")
        db.session.rollback()
        if not cloudinary_configured():
            abort(503, "Photo storage is unavailable.")
        try:
            photo = download_photo(public_id)
        except PhotoStorageError as error:
            app.logger.warning("Saved photo lookup failed for scan %s: %s", scan_id, error)
            abort(502, f"Could not load the saved photo. {error}")
        return Response(photo, mimetype="image/jpeg",
                        headers={"X-Content-Type-Options": "nosniff"})

    @app.delete("/scans")
    @require_user
    def clear_scans():
        scans = db.session.scalars(db.select(Scan)
            .filter_by(user_id=g.user.id).with_for_update()).all()
        now = utc_now()
        public_ids = [
            public_id
            for scan in scans
            for public_id in (scan.photo_public_id, scan.secondary_photo_public_id)
            if public_id
        ]
        for public_id in public_ids:
            db.session.add(PhotoCleanup(public_id=public_id, ready_at=now))
        for scan in scans:
            db.session.delete(scan)
        db.session.commit()

        removed = process_photo_cleanup(public_ids[:2]) if cloudinary_configured() else 0
        return {"ok": True, "photos_pending_deletion": len(public_ids) - removed}

    @app.post("/scans")
    @require_user
    def submit_scan():
        scan_type = request.form.get("type")
        if scan_type not in ("nailBed", "conjunctiva"):
            abort(400, "Choose Nail Bed or Conjunctiva.")
        try:
            submission_id = str(UUID(request.form.get("submission_id", "")))
            age = int(request.form.get("age", ""))
            if not 0 <= age <= 130:
                raise ValueError
        except ValueError:
            abort(400, "Enter a valid age and submission ID.")

        user_id = g.user.id
        query = db.select(Scan).filter_by(user_id=user_id, submission_id=submission_id)
        existing = db.session.scalar(query)
        if existing is not None:
            return existing.public()

        gender = text_field(request.form, "gender", 50)
        symptoms = text_field(request.form, "symptoms", 1000)
        notes = text_field(request.form, "notes", 1000, required=False)
        quality = request.form.get("quality_status", "skipped")
        if not valid_photo_status(quality):
            abort(400, "Unknown photo quality status.")
        photo = normalize_photo(request.files.get("photo"))
        secondary_file = request.files.get("secondary_photo")
        secondary_photo = normalize_photo(secondary_file) if secondary_file is not None else None
        if not cloudinary_configured():
            abort(503, "Photo storage needs to be configured on the server.")

        photos = [photo] if secondary_photo is None else [photo, secondary_photo]
        public_ids = [f"anemoscan/{uuid4().hex}" for _ in photos]
        ready_at = utc_now() + timedelta(minutes=15)
        db.session.add_all(
            PhotoCleanup(public_id=public_id, ready_at=ready_at) for public_id in public_ids
        )
        db.session.commit()
        try:
            for public_id, photo_bytes in zip(public_ids, photos):
                upload_photo(public_id, photo_bytes)
        except PhotoStorageError:
            abort(502, "Could not save the photos. Please try again.")

        scan = Scan(
            user_id=user_id, submission_id=submission_id, scan_type=scan_type,
            age=age, gender=gender, symptoms=symptoms, notes=notes,
            quality_status=quality,
            photo_public_id=public_ids[0],
            secondary_photo_public_id=public_ids[1] if len(public_ids) > 1 else None,
        )
        db.session.add(scan)
        try:
            db.session.flush()
            db.session.execute(db.delete(PhotoCleanup).where(
                PhotoCleanup.public_id.in_(public_ids)
            ))
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            existing = db.session.scalar(query)
            if existing is None:
                raise
            return existing.public()

        return scan.public(), 201

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))

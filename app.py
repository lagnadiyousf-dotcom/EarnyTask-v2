import os
import secrets
import hmac
import calendar as month_calendar
from collections import defaultdict
from datetime import date, datetime, timedelta

import stripe
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
    has_request_context,
)
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from authlib.integrations.flask_client import OAuth
except Exception:  # Authlib may not be installed yet
    OAuth = None

app = Flask(__name__)
IS_PRODUCTION = (
    os.environ.get("RAILWAY_ENVIRONMENT_NAME") is not None
    or os.environ.get("RAILWAY_ENVIRONMENT") is not None
    or os.environ.get("RENDER") == "true"
    or os.environ.get("FLASK_ENV") == "production"
)
_secret = os.environ.get("FLASK_SECRET_KEY", "").strip()
if IS_PRODUCTION and not _secret:
    raise RuntimeError("FLASK_SECRET_KEY must be set in production.")
app.config["SECRET_KEY"] = _secret or "dev_secret_change_me"
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Database
database_url = os.environ.get("DATABASE_URL", "sqlite:///earnytask.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_SECURE"] = IS_PRODUCTION
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=14)
app.config["PREFERRED_URL_SCHEME"] = "https" if IS_PRODUCTION else "http"
db = SQLAlchemy(app)

# Login
login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)

# Stripe
stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_PRICE_MONTHLY = os.environ.get("STRIPE_PRICE_MONTHLY", "price_1SuPd5Icq4JhIH7xxg8rygdV").strip()
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
APP_DOMAIN = os.environ.get("APP_DOMAIN", "").rstrip("/")
FREE_LIMIT_CHILDREN = int(os.environ.get("FREE_LIMIT_CHILDREN", "1"))
FREE_LIMIT_TEMPLATES = int(os.environ.get("FREE_LIMIT_TEMPLATES", "3"))

# Google OAuth config
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
if not IS_PRODUCTION:
    os.environ.setdefault("AUTHLIB_INSECURE_TRANSPORT", "1")

# OAuth (Google)
oauth = OAuth(app) if OAuth else None
if oauth and GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def _resolve_app_domain():
    if APP_DOMAIN:
        return APP_DOMAIN
    if has_request_context():
        return request.url_root.rstrip("/")
    return "http://127.0.0.1:5000"


def _ensure_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _login_user_secure(user):
    pending_invite = session.get("pending_invite_token")
    session.clear()
    if pending_invite:
        session["pending_invite_token"] = pending_invite
    login_user(user)
    _ensure_csrf_token()


@app.context_processor
def inject_csrf_token():
    return {
        "csrf_token": _ensure_csrf_token(),
        "is_child_account": _is_child_account(),
    }


@app.before_request
def validate_csrf():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None
    if request.endpoint == "stripe_webhook":
        return None
    expected = session.get("_csrf_token")
    provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not provided or not hmac.compare_digest(expected, provided):
        abort(400, "Invalid or missing CSRF token.")
    return None


@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "img-src 'self' data: https:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "connect-src 'self' https://api.stripe.com;",
    )
    if IS_PRODUCTION:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# --- Models ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=True)
    name = db.Column(db.String(120), nullable=True)
    google_sub = db.Column(db.String(255), unique=True, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    memberships = db.relationship("Membership", backref="user", lazy=True)


class Family(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_rollover_at = db.Column(db.DateTime, nullable=True)
    join_code = db.Column(db.String(10), nullable=True)

    memberships = db.relationship("Membership", backref="family", lazy=True, cascade="all, delete-orphan")
    children = db.relationship("Child", backref="family", lazy=True, cascade="all, delete-orphan")
    chores = db.relationship("ChoreTemplate", backref="family", lazy=True, cascade="all, delete-orphan")
    notifications = db.relationship("Notification", backref="family", lazy=True, cascade="all, delete-orphan")
    subscription = db.relationship("Subscription", backref="family", uselist=False, cascade="all, delete-orphan")


class Membership(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False)
    role = db.Column(db.String(20), default="parent")  # parent, child
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Child(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    gender = db.Column(db.String(20), nullable=True)
    relationship = db.Column(db.String(50), nullable=True)
    birthdate = db.Column(db.Date, nullable=True)
    balance = db.Column(db.Float, default=0.0)
    goal_name = db.Column(db.String(120), default="New Goal")
    goal_amount = db.Column(db.Float, default=25.0)
    avatar_color = db.Column(db.String(20), default="mint")
    invite_code = db.Column(db.String(12), nullable=True, unique=True)
    invite_used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ChoreTemplate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    value = db.Column(db.Float, nullable=False)
    recurrence = db.Column(db.String(20), default="weekly")  # daily, weekly, monthly
    assigned_child_id = db.Column(db.Integer, db.ForeignKey("child.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    instances = db.relationship("ChoreInstance", backref="template", lazy=True, cascade="all, delete-orphan")


class ChoreInstance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    template_id = db.Column(db.Integer, db.ForeignKey("chore_template.id"), nullable=False)
    due_date = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(20), default="pending")  # pending, completed, approved
    completed_at = db.Column(db.DateTime, nullable=True)
    approved_at = db.Column(db.DateTime, nullable=True)
    completion_note = db.Column(db.String(255), nullable=True)


class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    message = db.Column(db.String(255), nullable=False)
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Invite(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False)
    token = db.Column(db.String(255), unique=True, nullable=False)
    role = db.Column(db.String(20), default="parent")
    expires_at = db.Column(db.DateTime, nullable=True)
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Achievement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False)
    child_id = db.Column(db.Integer, db.ForeignKey("child.id"), nullable=False)
    code = db.Column(db.String(50), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    unlocked_at = db.Column(db.DateTime, default=datetime.utcnow)


class Subscription(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    family_id = db.Column(db.Integer, db.ForeignKey("family.id"), nullable=False, unique=True)
    stripe_customer_id = db.Column(db.String(255), nullable=True)
    stripe_subscription_id = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(50), default="inactive")  # active, past_due, canceled, inactive
    current_period_end = db.Column(db.DateTime, nullable=True)


# --- Helpers ---
def _current_family():
    family_id = session.get("active_family_id")
    if not family_id:
        return None
    return Family.query.get(family_id)


def _current_membership():
    family = _current_family()
    if not family:
        return None
    return Membership.query.filter_by(user_id=current_user.id, family_id=family.id).first()


def _is_child_account():
    if not current_user.is_authenticated:
        return False
    membership = _current_membership()
    return bool(membership and membership.role == "child")


def _require_family():
    family = _current_family()
    if not family:
        flash("Select or create a family to continue.", "error")
        return redirect(url_for("families"))
    return family


def _require_parent():
    family = _require_family()
    if not isinstance(family, Family):
        return family
    membership = Membership.query.filter_by(user_id=current_user.id, family_id=family.id).first()
    if not membership or membership.role != "parent":
        flash("Parent access required.", "error")
        return redirect(url_for("dashboard"))
    return family


def _create_notification(family_id, message, user_id=None):
    note = Notification(family_id=family_id, message=message, user_id=user_id)
    db.session.add(note)
    db.session.commit()


def _next_due_date(recurrence):
    today = datetime.utcnow().date()
    return _next_due_date_from(today, recurrence)


def _next_due_date_from(start_date, recurrence):
    if recurrence == "daily":
        return start_date + timedelta(days=1)
    if recurrence == "monthly":
        return start_date + timedelta(days=30)
    return start_date + timedelta(days=7)


def _generate_join_code():
    while True:
        code = str(secrets.randbelow(900000) + 100000)
        exists = Family.query.filter_by(join_code=code).first()
        if not exists:
            return code


def _ensure_family_code(family):
    if not family.join_code:
        family.join_code = _generate_join_code()
        db.session.commit()


def _accept_invite_for_user(user, token):
    invite = Invite.query.filter_by(token=token).first()
    if not invite or invite.used_at or (invite.expires_at and invite.expires_at < datetime.utcnow()):
        flash("Invite is invalid or expired.", "error")
        return None
    membership = Membership.query.filter_by(user_id=user.id, family_id=invite.family_id).first()
    if not membership:
        db.session.add(Membership(user_id=user.id, family_id=invite.family_id, role=invite.role))
    invite.used_at = datetime.utcnow()
    db.session.commit()
    flash("You joined the family!", "success")
    return invite.family_id


def _consume_pending_invite(user):
    token = session.pop("pending_invite_token", None)
    if not token:
        return None
    return _accept_invite_for_user(user, token)


def _handle_add_child(family, redirect_endpoint):
    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    if not is_premium and Child.query.filter_by(family_id=family.id).count() >= FREE_LIMIT_CHILDREN:
        flash(f"Upgrade to Premium to add more than {FREE_LIMIT_CHILDREN} child.", "error")
        return redirect(url_for(redirect_endpoint))
    name = request.form.get("name", "").strip()
    if not name:
        flash("Child name is required.", "error")
        return redirect(url_for(redirect_endpoint))
    gender = request.form.get("gender", "").strip() or None
    relationship = request.form.get("relationship", "").strip() or None
    birthdate_raw = request.form.get("birthdate", "").strip()
    birthdate = None
    if birthdate_raw:
        try:
            birthdate = datetime.strptime(birthdate_raw, "%Y-%m-%d").date()
        except ValueError:
            flash("Birthdate must be in YYYY-MM-DD format.", "error")
            return redirect(url_for(redirect_endpoint))
        if birthdate > datetime.utcnow().date():
            flash("Birthdate cannot be in the future.", "error")
            return redirect(url_for(redirect_endpoint))
    goal_name = request.form.get("goal_name", "New Goal").strip()
    goal_amount_raw = request.form.get("goal_amount", "25").strip()
    try:
        goal_amount = float(goal_amount_raw or 25)
    except ValueError:
        flash("Goal amount must be a number.", "error")
        return redirect(url_for(redirect_endpoint))
    if goal_amount <= 0:
        flash("Goal amount must be greater than zero.", "error")
        return redirect(url_for(redirect_endpoint))
    avatar_color = request.form.get("avatar_color") or _default_avatar_color()
    if avatar_color not in _available_avatar_colors():
        avatar_color = _default_avatar_color()
    child = Child(
        family_id=family.id,
        name=name,
        gender=gender,
        relationship=relationship,
        birthdate=birthdate,
        goal_name=goal_name,
        goal_amount=goal_amount,
        avatar_color=avatar_color,
    )
    db.session.add(child)
    db.session.commit()
    _create_notification(family.id, f"Added child profile for {name}.")
    return redirect(url_for("dashboard"))


def _current_child_profile(family_id):
    return Child.query.filter_by(family_id=family_id, user_id=current_user.id).first()


def _available_avatar_colors():
    return ["mint", "sky", "sunset", "lilac", "gold"]


def _default_avatar_color():
    return secrets.choice(_available_avatar_colors())


def _generate_child_code():
    while True:
        code = secrets.token_urlsafe(6).replace("-", "").replace("_", "")[:8].upper()
        exists = Child.query.filter_by(invite_code=code).first()
        if not exists:
            return code


def _view_as_child_id():
    return session.get("view_as_child_id")


def _run_premium_rollover_if_needed(family, is_premium):
    if not is_premium:
        return
    now = datetime.utcnow()
    if family.last_rollover_at and (now - family.last_rollover_at) < timedelta(hours=20):
        return
    templates = ChoreTemplate.query.filter_by(family_id=family.id).all()
    for template in templates:
        due_date = _next_due_date(template.recurrence)
        db.session.add(ChoreInstance(template_id=template.id, due_date=due_date))
    family.last_rollover_at = now
    db.session.commit()


def _ensure_recurring_instances(family, days_ahead=35):
    today = datetime.utcnow().date()
    horizon = today + timedelta(days=days_ahead)
    templates = ChoreTemplate.query.filter_by(family_id=family.id).all()
    for template in templates:
        last_instance = (
            ChoreInstance.query.filter_by(template_id=template.id)
            .order_by(ChoreInstance.due_date.desc())
            .first()
        )
        if last_instance:
            next_due = _next_due_date_from(last_instance.due_date, template.recurrence)
        else:
            next_due = today
        while next_due <= horizon:
            exists = ChoreInstance.query.filter_by(template_id=template.id, due_date=next_due).first()
            if not exists:
                db.session.add(ChoreInstance(template_id=template.id, due_date=next_due))
            next_due = _next_due_date_from(next_due, template.recurrence)
    db.session.commit()


def _child_approved_dates(child_id):
    instances = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(ChoreTemplate.assigned_child_id == child_id, ChoreInstance.status == "approved")
        .order_by(ChoreInstance.approved_at.desc())
        .all()
    )
    dates = []
    for inst in instances:
        if inst.approved_at:
            dates.append(inst.approved_at.date())
    return dates


def _current_streak_days(child_id):
    dates = _child_approved_dates(child_id)
    if not dates:
        return 0
    streak = 1
    for idx in range(1, len(dates)):
        if dates[idx - 1] - dates[idx] == timedelta(days=1):
            streak += 1
        else:
            break
    return streak


def _maybe_unlock_achievements(family_id, child_id):
    streak = _current_streak_days(child_id)
    approved_count = _child_approved_count(child_id)
    earnings_total = _child_total_earnings(child_id)
    milestones = {
        3: ("streak_3", "3-Day Streak"),
        7: ("streak_7", "7-Day Streak"),
        14: ("streak_14", "14-Day Streak"),
    }
    for days, (code, title) in milestones.items():
        if streak >= days:
            exists = Achievement.query.filter_by(family_id=family_id, child_id=child_id, code=code).first()
            if not exists:
                db.session.add(Achievement(family_id=family_id, child_id=child_id, code=code, title=title))
                db.session.commit()

    chore_milestones = {
        1: ("chores_1", "First Chore"),
        5: ("chores_5", "5 Chores Done"),
        10: ("chores_10", "10 Chores Done"),
        25: ("chores_25", "25 Chores Done"),
        50: ("chores_50", "50 Chores Done"),
    }
    for count, (code, title) in chore_milestones.items():
        if approved_count >= count:
            exists = Achievement.query.filter_by(family_id=family_id, child_id=child_id, code=code).first()
            if not exists:
                db.session.add(Achievement(family_id=family_id, child_id=child_id, code=code, title=title))
                db.session.commit()

    earnings_milestones = {
        10: ("earn_10", "$10 Earned"),
        25: ("earn_25", "$25 Earned"),
        50: ("earn_50", "$50 Earned"),
        100: ("earn_100", "$100 Earned"),
    }
    for amount, (code, title) in earnings_milestones.items():
        if earnings_total >= amount:
            exists = Achievement.query.filter_by(family_id=family_id, child_id=child_id, code=code).first()
            if not exists:
                db.session.add(Achievement(family_id=family_id, child_id=child_id, code=code, title=title))
                db.session.commit()


def _child_total_earnings(child_id):
    approved_instances = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(ChoreTemplate.assigned_child_id == child_id, ChoreInstance.status == "approved")
        .all()
    )
    return round(sum(item.template.value for item in approved_instances), 2)


def _child_approved_count(child_id):
    return (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(ChoreTemplate.assigned_child_id == child_id, ChoreInstance.status == "approved")
        .count()
    )


def _child_xp_info(child_id):
    approved_count = _child_approved_count(child_id)
    earnings = _child_total_earnings(child_id)
    xp = int(approved_count * 12 + earnings * 10)
    level_steps = [0, 60, 140, 240, 360, 520, 720, 980, 1300, 1700]
    level = 1
    for idx, step in enumerate(level_steps):
        if xp >= step:
            level = idx + 1
    current_floor = level_steps[level - 1]
    next_target = level_steps[level] if level < len(level_steps) else level_steps[-1] + 500
    span = max(next_target - current_floor, 1)
    progress = max(min((xp - current_floor) / span, 1), 0)
    progress_pct = int(round(progress * 100))
    return {
        "xp": xp,
        "level": level,
        "level_label": f"Level {level}",
        "progress_pct": progress_pct,
        "xp_to_next": max(next_target - xp, 0),
    }


def _child_weekly_earnings(child_id, days=7):
    today = datetime.utcnow().date()
    start_day = today - timedelta(days=days - 1)
    approved_instances = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(
            ChoreTemplate.assigned_child_id == child_id,
            ChoreInstance.status == "approved",
            ChoreInstance.approved_at.isnot(None),
            ChoreInstance.approved_at >= datetime.combine(start_day, datetime.min.time()),
        )
        .all()
    )
    earnings_by_day = defaultdict(float)
    for item in approved_instances:
        earnings_by_day[item.approved_at.date()] += item.template.value

    labels = []
    values = []
    for index in range(days):
        day = start_day + timedelta(days=index)
        labels.append(day.strftime("%a"))
        values.append(round(earnings_by_day.get(day, 0.0), 2))
    return labels, values


def _streak_status_label(streak):
    if streak >= 14:
        return "Outstanding consistency"
    if streak >= 7:
        return "Strong momentum"
    if streak >= 3:
        return "Building momentum"
    if streak >= 1:
        return "Good start"
    return "Start with one completed chore"


def _family_weekly_activity(family_id, days=7):
    today = datetime.utcnow().date()
    start_day = today - timedelta(days=days - 1)
    start_dt = datetime.combine(start_day, datetime.min.time())
    instances = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(
            ChoreTemplate.family_id == family_id,
            db.or_(ChoreInstance.completed_at >= start_dt, ChoreInstance.approved_at >= start_dt),
        )
        .all()
    )
    completed_by_day = defaultdict(int)
    approved_by_day = defaultdict(int)
    for item in instances:
        if item.completed_at and item.completed_at.date() >= start_day:
            completed_by_day[item.completed_at.date()] += 1
        if item.approved_at and item.approved_at.date() >= start_day:
            approved_by_day[item.approved_at.date()] += 1

    labels = []
    completed_values = []
    approved_values = []
    for index in range(days):
        day = start_day + timedelta(days=index)
        labels.append(day.strftime("%a"))
        completed_values.append(completed_by_day.get(day, 0))
        approved_values.append(approved_by_day.get(day, 0))
    max_value = max(max(completed_values or [0]), max(approved_values or [0]), 1)
    return labels, completed_values, approved_values, max_value


def _month_bounds(year, month):
    first_day = date(year, month, 1)
    _, days_in_month = month_calendar.monthrange(year, month)
    last_day = date(year, month, days_in_month)
    return first_day, last_day


def _calendar_month_matrix(family_id, year, month, child_id=None):
    today = datetime.utcnow().date()
    first_day, last_day = _month_bounds(year, month)
    query = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(
            ChoreTemplate.family_id == family_id,
            ChoreInstance.due_date >= first_day,
            ChoreInstance.due_date <= last_day,
        )
    )

    if child_id is not None:
        query = query.filter(ChoreTemplate.assigned_child_id == child_id)

    instances = query.order_by(ChoreInstance.due_date.asc()).all()
    child_names = {}
    default_child_name = ""
    if child_id is None:
        children = Child.query.filter_by(family_id=family_id).all()
        child_names = {kid.id: kid.name for kid in children}
        default_child_name = "Unassigned"

    events_by_day = defaultdict(list)
    for item in instances:
        events_by_day[item.due_date].append(
            {
                "title": item.template.title,
                "status": item.status,
                "child_name": child_names.get(item.template.assigned_child_id, default_child_name),
                "value": item.template.value,
            }
        )

    calendar_matrix = []
    cal = month_calendar.Calendar(firstweekday=6)  # Sunday-first
    for week in cal.monthdatescalendar(year, month):
        week_cells = []
        for day_value in week:
            week_cells.append(
                {
                    "date": day_value,
                    "day": day_value.day,
                    "in_month": day_value.month == month,
                    "is_today": day_value == today,
                    "events": events_by_day.get(day_value, []),
                }
            )
        calendar_matrix.append(week_cells)

    return {
        "month_label": first_day.strftime("%B %Y"),
        "calendar_matrix": calendar_matrix,
        "first_day": first_day,
        "last_day": last_day,
    }

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# --- Auth Routes ---
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        email = request.form.get("email", "").lower().strip()
        password = request.form.get("password", "")
        name = request.form.get("name", "").strip()
        if not email or not password:
            flash("Email and password are required.", "error")
            return redirect(url_for("signup"))
        if User.query.filter_by(email=email).first():
            flash("Account already exists. Please log in.", "error")
            return redirect(url_for("login"))
        user = User(email=email, password_hash=generate_password_hash(password), name=name)
        db.session.add(user)
        db.session.commit()
        _login_user_secure(user)
        invited_family_id = _consume_pending_invite(user)
        if invited_family_id:
            session["active_family_id"] = invited_family_id
            return redirect(url_for("dashboard"))
        return redirect(url_for("families"))
    return render_template("auth_signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").lower().strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if not user or not user.password_hash or not check_password_hash(user.password_hash, password):
            flash("Invalid email or password.", "error")
            return redirect(url_for("login"))
        _login_user_secure(user)
        invited_family_id = _consume_pending_invite(user)
        if invited_family_id:
            session["active_family_id"] = invited_family_id
            return redirect(url_for("dashboard"))
        memberships = Membership.query.filter_by(user_id=user.id).all()
        if len(memberships) == 1:
            session["active_family_id"] = memberships[0].family_id
            return redirect(url_for("dashboard"))
        return redirect(url_for("families"))
    return render_template("auth_login.html")


@app.route("/child/register", methods=["GET", "POST"])
def child_register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        email = request.form.get("email", "").lower().strip()
        password = request.form.get("password", "")
        child = Child.query.filter_by(invite_code=code).first()
        if not child or child.user_id or child.invite_used_at:
            flash("Invalid or used invite code. Ask a parent for a new one.", "error")
            return redirect(url_for("child_register"))
        if not email or not password:
            flash("Email and password are required.", "error")
            return redirect(url_for("child_register"))
        if User.query.filter_by(email=email).first():
            flash("An account with that email already exists.", "error")
            return redirect(url_for("login"))
        family = Family.query.get(child.family_id)
        if not family:
            flash("Family not found. Ask a parent to re-invite you.", "error")
            return redirect(url_for("child_register"))
        user = User(email=email, password_hash=generate_password_hash(password), name=child.name)
        db.session.add(user)
        db.session.flush()
        db.session.add(Membership(user_id=user.id, family_id=family.id, role="child"))
        child.user_id = user.id
        child.invite_used_at = datetime.utcnow()
        child.invite_code = None
        db.session.commit()
        _login_user_secure(user)
        session["active_family_id"] = family.id
        _create_notification(family.id, f"{child.name} joined as a child.")
        return redirect(url_for("dashboard"))
    return render_template("auth_child_register.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    return redirect(url_for("login"))


@app.route("/login/google")
def login_google():
    if not oauth or not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        flash("Google login is not configured yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.", "error")
        return redirect(url_for("login"))
    redirect_uri = url_for("google_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri)


@app.route("/login/google/callback")
def google_callback():
    if not oauth or not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        abort(404)
    token = oauth.google.authorize_access_token()
    user_info = token.get("userinfo")
    if not user_info:
        user_info = oauth.google.parse_id_token(token)
    google_sub = user_info.get("sub")
    email = user_info.get("email", "").lower().strip()
    name = user_info.get("name", "")

    user = User.query.filter_by(google_sub=google_sub).first()
    if not user:
        user = User.query.filter_by(email=email).first()
    if not user:
        user = User(email=email, google_sub=google_sub, name=name)
        db.session.add(user)
        db.session.commit()
    else:
        user.google_sub = google_sub
        if name and not user.name:
            user.name = name
        db.session.commit()

    _login_user_secure(user)
    return redirect(url_for("families"))


# --- Family Routes ---
@app.route("/")
def root():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")


@app.route("/landing")
def landing():
    return render_template("landing.html")


@app.route("/families", methods=["GET", "POST"])
@login_required
def families():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Family name is required.", "error")
            return redirect(url_for("families"))
        family = Family(name=name, join_code=_generate_join_code())
        db.session.add(family)
        db.session.flush()
        membership = Membership(user_id=current_user.id, family_id=family.id, role="parent")
        db.session.add(membership)
        db.session.add(Subscription(family_id=family.id, status="inactive"))
        db.session.commit()
        session["active_family_id"] = family.id
        return redirect(url_for("dashboard"))

    memberships = Membership.query.filter_by(user_id=current_user.id).all()
    families_list = [m.family for m in memberships]
    active_family = _current_family()
    active_membership = _current_membership()
    subscription = None
    is_premium = False
    family_members = []
    if active_family:
        _ensure_family_code(active_family)
        subscription = Subscription.query.filter_by(family_id=active_family.id).first()
        is_premium = subscription and subscription.status == "active"
        memberships = Membership.query.filter_by(family_id=active_family.id).all()
        for m in memberships:
            user = User.query.get(m.user_id)
            if user:
                family_members.append(
                    {
                        "name": user.name or user.email,
                        "email": user.email,
                        "role": m.role,
                    }
                )
    invites = []
    if is_premium and active_family:
        invites = Invite.query.filter_by(family_id=active_family.id).all()
    return render_template(
        "families.html",
        families=families_list,
        is_premium=is_premium,
        invites=invites,
        active_family=active_family,
        active_membership=active_membership,
        family_members=family_members,
        app_domain=request.url_root.rstrip("/") or _resolve_app_domain(),
    )


@app.route("/families/select/<int:family_id>")
@login_required
def select_family(family_id):
    membership = Membership.query.filter_by(user_id=current_user.id, family_id=family_id).first()
    if not membership:
        flash("You don't have access to that family.", "error")
        return redirect(url_for("families"))
    session["active_family_id"] = family_id
    session.pop("view_as_child_id", None)
    return redirect(url_for("dashboard"))


@app.route("/view/parent")
@login_required
def view_parent():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    session.pop("view_as_child_id", None)
    return redirect(url_for("dashboard"))


@app.route("/view/child/<int:child_id>")
@login_required
def view_child(child_id):
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    child = Child.query.filter_by(id=child_id, family_id=family.id).first()
    if not child:
        flash("Child not found for this family.", "error")
        return redirect(url_for("dashboard"))
    session["view_as_child_id"] = child.id
    return redirect(url_for("dashboard"))


@app.route("/families/code/refresh", methods=["POST"])
@login_required
def refresh_family_code():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    family.join_code = _generate_join_code()
    db.session.commit()
    flash("Family code refreshed.", "success")
    return redirect(url_for("families"))


# --- Dashboard ---
@app.route("/dashboard")
@login_required
def dashboard():
    family = _require_family()
    if not isinstance(family, Family):
        return family

    membership = _current_membership()
    if not membership:
        flash("Select a family to continue.", "error")
        return redirect(url_for("families"))

    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    _ensure_recurring_instances(family)
    notifications = Notification.query.filter_by(family_id=family.id).order_by(Notification.created_at.desc()).limit(10).all()

    if membership.role == "child":
        child = _current_child_profile(family.id)
        chores = []
        streak = 0
        first_name = ""
        total_earnings = 0.0
        streak_status = _streak_status_label(0)
        weekly_labels = []
        weekly_earnings = []
        child_calendar_month_label = datetime.utcnow().strftime("%B %Y")
        child_calendar_matrix = []
        xp_info = {"xp": 0, "level": 1, "level_label": "Level 1", "progress_pct": 0, "xp_to_next": 60}
        badges = []
        if child:
            chores = (
                ChoreInstance.query.join(ChoreTemplate)
                .filter(ChoreTemplate.assigned_child_id == child.id)
                .order_by(ChoreInstance.due_date.asc())
                .all()
            )
            first_name = child.name.split()[0]
            streak = _current_streak_days(child.id)
            total_earnings = _child_total_earnings(child.id)
            streak_status = _streak_status_label(streak)
            weekly_labels, weekly_earnings = _child_weekly_earnings(child.id)
            today = datetime.utcnow().date()
            calendar_data = _calendar_month_matrix(family.id, today.year, today.month, child_id=child.id)
            child_calendar_month_label = calendar_data["month_label"]
            child_calendar_matrix = calendar_data["calendar_matrix"]
            xp_info = _child_xp_info(child.id)
            badges = Achievement.query.filter_by(family_id=family.id, child_id=child.id).order_by(
                Achievement.unlocked_at.desc()
            ).all()
        latest_note = None
        if child and child.user_id:
            latest_note = (
                Notification.query.filter_by(family_id=family.id, user_id=child.user_id)
                .order_by(Notification.created_at.desc())
                .first()
            )
        return render_template(
            "dashboard_child.html",
            family=family,
            child=child,
            chores=chores,
            notifications=notifications,
            is_premium=is_premium,
            view_as_parent=False,
            streak=streak,
            latest_note=latest_note,
            first_name=first_name,
            total_earnings=total_earnings,
            streak_status=streak_status,
            weekly_labels=weekly_labels,
            weekly_earnings=weekly_earnings,
            child_calendar_month_label=child_calendar_month_label,
            child_calendar_matrix=child_calendar_matrix,
            xp_info=xp_info,
            badges=badges,
        )

    view_child_id = _view_as_child_id()
    if view_child_id:
        child = Child.query.filter_by(id=view_child_id, family_id=family.id).first()
        if child:
            chores = (
                ChoreInstance.query.join(ChoreTemplate)
                .filter(ChoreTemplate.assigned_child_id == child.id)
                .order_by(ChoreInstance.due_date.asc())
                .all()
            )
            streak = _current_streak_days(child.id)
            weekly_labels, weekly_earnings = _child_weekly_earnings(child.id)
            today = datetime.utcnow().date()
            calendar_data = _calendar_month_matrix(family.id, today.year, today.month, child_id=child.id)
            xp_info = _child_xp_info(child.id)
            badges = Achievement.query.filter_by(family_id=family.id, child_id=child.id).order_by(
                Achievement.unlocked_at.desc()
            ).all()
            return render_template(
                "dashboard_child.html",
                family=family,
                child=child,
                chores=chores,
                notifications=notifications,
                is_premium=is_premium,
                view_as_parent=True,
                streak=streak,
                latest_note=None,
                first_name=child.name.split()[0],
                total_earnings=_child_total_earnings(child.id),
                streak_status=_streak_status_label(streak),
                weekly_labels=weekly_labels,
                weekly_earnings=weekly_earnings,
                child_calendar_month_label=calendar_data["month_label"],
                child_calendar_matrix=calendar_data["calendar_matrix"],
                xp_info=xp_info,
                badges=badges,
            )
        session.pop("view_as_child_id", None)

    _ensure_family_code(family)
    children = Child.query.filter_by(family_id=family.id).all()
    templates = ChoreTemplate.query.filter_by(family_id=family.id).all()
    instances = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(ChoreTemplate.family_id == family.id)
        .order_by(ChoreInstance.due_date.asc())
        .all()
    )
    return render_template(
        "dashboard.html",
        family=family,
        children=children,
        templates=templates,
        chores=instances,
        notifications=notifications,
        subscription=subscription,
        is_premium=is_premium,
        free_limits={
            "children": FREE_LIMIT_CHILDREN,
            "templates": FREE_LIMIT_TEMPLATES,
        },
        avatar_colors=_available_avatar_colors(),
    )


# --- Children / Profiles ---
@app.route("/children/add", methods=["POST"])
@login_required
def add_child():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    return _handle_add_child(family, "dashboard")


@app.route("/children/new", methods=["GET", "POST"])
@login_required
def child_new():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    if request.method == "POST":
        return _handle_add_child(family, "child_new")
    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    children = Child.query.filter_by(family_id=family.id).all()
    return render_template(
        "child_new.html",
        family=family,
        is_premium=is_premium,
        children=children,
        free_limits={"children": FREE_LIMIT_CHILDREN},
        avatar_colors=_available_avatar_colors(),
    )


# --- Chores ---
@app.route("/chores/template/add", methods=["POST"])
@login_required
def add_chore_template():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    return _handle_add_chore(family, "dashboard")


def _handle_add_chore(family, redirect_endpoint):
    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    if not is_premium and ChoreTemplate.query.filter_by(family_id=family.id).count() >= FREE_LIMIT_TEMPLATES:
        flash(f"Upgrade to Premium to add more than {FREE_LIMIT_TEMPLATES} templates.", "error")
        return redirect(url_for(redirect_endpoint))
    title = request.form.get("title", "").strip()
    if not title:
        flash("Chore title is required.", "error")
        return redirect(url_for(redirect_endpoint))
    value_raw = request.form.get("value", "1").strip()
    try:
        value = float(value_raw)
    except ValueError:
        flash("Chore value must be a number.", "error")
        return redirect(url_for(redirect_endpoint))
    if value <= 0:
        flash("Chore value must be greater than zero.", "error")
        return redirect(url_for(redirect_endpoint))
    recurrence = request.form.get("recurrence", "weekly")
    assigned_child_id = request.form.get("assigned_child_id") or None
    if not assigned_child_id:
        flash("Select a child to assign the chore.", "error")
        return redirect(url_for(redirect_endpoint))
    try:
        assigned_child_id = int(assigned_child_id)
    except ValueError:
        flash("Invalid child selection.", "error")
        return redirect(url_for(redirect_endpoint))
    assigned_child = Child.query.filter_by(id=assigned_child_id, family_id=family.id).first()
    if not assigned_child:
        flash("Selected child is not in this family.", "error")
        return redirect(url_for(redirect_endpoint))
    template = ChoreTemplate(
        family_id=family.id,
        title=title,
        value=value,
        recurrence=recurrence,
        assigned_child_id=assigned_child_id,
    )
    db.session.add(template)
    db.session.commit()
    _ensure_recurring_instances(family)
    _create_notification(family.id, f"New chore template created: {title}.")
    return redirect(url_for("dashboard"))


@app.route("/chores/new", methods=["GET", "POST"])
@login_required
def chore_new():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    if request.method == "POST":
        return _handle_add_chore(family, "chore_new")
    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    templates = ChoreTemplate.query.filter_by(family_id=family.id).all()
    children = Child.query.filter_by(family_id=family.id).all()
    return render_template(
        "chore_new.html",
        family=family,
        is_premium=is_premium,
        templates=templates,
        children=children,
        free_limits={"templates": FREE_LIMIT_TEMPLATES},
    )


@app.route("/chores/<int:instance_id>/<action>", methods=["POST"])
@login_required
def chore_action(instance_id, action):
    family = _require_family()
    if not isinstance(family, Family):
        return family
    membership = _current_membership()
    if not membership:
        flash("Select a family to continue.", "error")
        return redirect(url_for("families"))
    instance = ChoreInstance.query.get(instance_id)
    if not instance:
        abort(404)
    if instance.template.family_id != family.id:
        abort(403)

    if action == "approve":
        if membership.role != "parent":
            flash("Parent approval required.", "error")
            return redirect(url_for("dashboard"))
        if instance.status != "completed":
            flash("Only completed chores can be approved.", "error")
            return redirect(url_for("dashboard"))
        instance.status = "approved"
        instance.approved_at = datetime.utcnow()
        if instance.template.assigned_child_id:
            child = Child.query.get(instance.template.assigned_child_id)
            if child:
                child.balance += instance.template.value
                _maybe_unlock_achievements(family.id, child.id)
        _create_notification(family.id, f"Chore approved and paid: {instance.template.title}.")
    elif action == "delete":
        if membership.role != "parent":
            flash("Parent access required.", "error")
            return redirect(url_for("dashboard"))
        db.session.delete(instance)
    else:
        abort(404)
    db.session.commit()
    return redirect(url_for("dashboard"))


@app.route("/chores/<int:instance_id>/complete", methods=["POST"])
@login_required
def complete_chore(instance_id):
    family = _require_family()
    if not isinstance(family, Family):
        return family
    membership = _current_membership()
    if not membership or membership.role != "child":
        flash("Only children can complete chores.", "error")
        return redirect(url_for("dashboard"))
    instance = ChoreInstance.query.get(instance_id)
    if not instance or instance.template.family_id != family.id:
        abort(404)
    child = _current_child_profile(family.id)
    if not child or instance.template.assigned_child_id != child.id:
        flash("You can only complete your assigned chores.", "error")
        return redirect(url_for("dashboard"))
    if instance.status != "pending":
        flash("This chore is no longer pending.", "error")
        return redirect(url_for("dashboard"))
    note = request.form.get("note", "").strip()
    instance.status = "completed"
    instance.completed_at = datetime.utcnow()
    instance.completion_note = note[:255] if note else None
    db.session.commit()
    _create_notification(family.id, f"Chore completed: {instance.template.title}.", user_id=child.user_id)
    return redirect(url_for("dashboard"))


# --- Recurrence ---
@app.route("/chores/rollover", methods=["POST"])
@login_required
def rollover_chores():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    templates = ChoreTemplate.query.filter_by(family_id=family.id).all()
    for template in templates:
        due_date = _next_due_date(template.recurrence)
        db.session.add(ChoreInstance(template_id=template.id, due_date=due_date))
    db.session.commit()
    flash("New chores generated for the next cycle.", "success")
    return redirect(url_for("dashboard"))


# --- Analytics ---
@app.route("/calendar")
@login_required
def chore_calendar():
    family = _require_family()
    if not isinstance(family, Family):
        return family
    membership = _current_membership()
    if not membership:
        flash("Select a family to continue.", "error")
        return redirect(url_for("families"))

    _ensure_recurring_instances(family)

    today = datetime.utcnow().date()
    try:
        year = int(request.args.get("year", today.year))
        month = int(request.args.get("month", today.month))
        if month < 1 or month > 12:
            raise ValueError
    except (TypeError, ValueError):
        year = today.year
        month = today.month

    child_id = None
    if membership.role == "child":
        child = _current_child_profile(family.id)
        child_id = child.id if child else -1

    calendar_data = _calendar_month_matrix(family.id, year, month, child_id=child_id)
    first_day = calendar_data["first_day"]
    last_day = calendar_data["last_day"]

    prev_first = (first_day - timedelta(days=1)).replace(day=1)
    next_first = (last_day + timedelta(days=1)).replace(day=1)

    return render_template(
        "calendar.html",
        family=family,
        membership=membership,
        month_label=calendar_data["month_label"],
        calendar_matrix=calendar_data["calendar_matrix"],
        prev_year=prev_first.year,
        prev_month=prev_first.month,
        next_year=next_first.year,
        next_month=next_first.month,
    )


@app.route("/analytics")
@login_required
def analytics():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    instances = (
        ChoreInstance.query.join(ChoreTemplate)
        .filter(ChoreTemplate.family_id == family.id)
        .all()
    )
    total = len(instances)
    completed = len([c for c in instances if c.status in ["completed", "approved"]])
    approved = len([c for c in instances if c.status == "approved"])
    completion_rate = int(round((completed / total) * 100)) if total else 0
    approval_rate = int(round((approved / completed) * 100)) if completed else 0
    week_labels, week_completed, week_approved, week_max = _family_weekly_activity(family.id)
    streaks = {}
    achievements = {}
    children = Child.query.filter_by(family_id=family.id).all()
    child_balances = {child.id: round(child.balance, 2) for child in children}
    if is_premium:
        for child in children:
            streaks[child.id] = _current_streak_days(child.id)
            achievements[child.id] = Achievement.query.filter_by(family_id=family.id, child_id=child.id).all()
    return render_template(
        "analytics.html",
        family=family,
        total=total,
        completed=completed,
        approved=approved,
        completion_rate=completion_rate,
        approval_rate=approval_rate,
        is_premium=is_premium,
        streaks=streaks,
        achievements=achievements,
        children=children,
        child_balances=child_balances,
        week_labels=week_labels,
        week_completed=week_completed,
        week_approved=week_approved,
        week_max=week_max,
    )


@app.route("/plans")
def plans():
    family = _current_family() if current_user.is_authenticated else None
    subscription = None
    is_premium = False
    can_checkout = False
    if family:
        subscription = Subscription.query.filter_by(family_id=family.id).first()
        is_premium = subscription and subscription.status == "active"
        membership = Membership.query.filter_by(user_id=current_user.id, family_id=family.id).first()
        can_checkout = bool(membership and membership.role == "parent")
    return render_template(
        "plans.html",
        is_premium=is_premium,
        subscription=subscription,
        can_checkout=can_checkout,
        free_limits={
            "children": FREE_LIMIT_CHILDREN,
            "templates": FREE_LIMIT_TEMPLATES,
        },
    )


@app.route("/families/invite", methods=["POST"])
@login_required
def create_invite():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    subscription = Subscription.query.filter_by(family_id=family.id).first()
    is_premium = subscription and subscription.status == "active"
    if not is_premium:
        flash("Invites are Premium only. Upgrade in Plans.", "error")
        return redirect(url_for("families"))
    role = request.form.get("role", "parent")
    token = secrets.token_urlsafe(24)
    invite = Invite(
        family_id=family.id,
        token=token,
        role=role,
        expires_at=datetime.utcnow() + timedelta(days=7),
    )
    db.session.add(invite)
    db.session.commit()
    flash("Invite link created.", "success")
    return redirect(url_for("families"))


@app.route("/children/nudge", methods=["POST"])
@login_required
def nudge_child():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    child_id = request.form.get("child_id")
    try:
        child_id = int(child_id)
    except (TypeError, ValueError):
        flash("Select a valid child to nudge.", "error")
        return redirect(url_for("dashboard"))
    message = request.form.get("message", "").strip() or "You have a chore waiting. Please check in!"
    child = Child.query.filter_by(id=child_id, family_id=family.id).first()
    if not child:
        flash("Child not found.", "error")
        return redirect(url_for("dashboard"))
    _create_notification(family.id, f"Nudge for {child.name}: {message}", user_id=child.user_id)
    flash("Nudge sent.", "success")
    return redirect(url_for("dashboard"))


@app.route("/children/invite/<int:child_id>", methods=["POST"])
@login_required
def invite_child(child_id):
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    child = Child.query.filter_by(id=child_id, family_id=family.id).first()
    if not child:
        flash("Child not found.", "error")
        return redirect(url_for("dashboard"))
    if child.user_id:
        flash("This child already has an account.", "error")
        return redirect(url_for("dashboard"))
    child.invite_code = _generate_child_code()
    child.invite_used_at = None
    db.session.commit()
    flash(f"Invite code generated for {child.name}.", "success")
    return redirect(url_for("dashboard"))


@app.route("/invite/<token>")
def accept_invite(token):
    if not current_user.is_authenticated:
        session["pending_invite_token"] = token
        flash("Log in to accept the invite.", "info")
        return redirect(url_for("login"))
    family_id = _accept_invite_for_user(current_user, token)
    if family_id:
        session["active_family_id"] = family_id
        return redirect(url_for("dashboard"))
    return redirect(url_for("families"))


# --- Stripe Subscription ---
@app.route("/billing/checkout", methods=["POST"])
@login_required
def create_checkout():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    if not stripe.api_key:
        flash("Stripe is not configured.", "error")
        return redirect(url_for("plans"))
    if not STRIPE_PRICE_MONTHLY:
        flash("Stripe monthly price is not configured.", "error")
        return redirect(url_for("plans"))

    sub = Subscription.query.filter_by(family_id=family.id).first()
    if not sub:
        sub = Subscription(family_id=family.id, status="inactive")
        db.session.add(sub)
        db.session.commit()

    # Use the current request host for Stripe redirects to avoid stale APP_DOMAIN misroutes.
    app_domain = request.url_root.rstrip("/") or _resolve_app_domain()
    checkout_args = {
        "mode": "subscription",
        "line_items": [{"price": STRIPE_PRICE_MONTHLY, "quantity": 1}],
        "success_url": app_domain + "/billing/success?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": app_domain + "/billing/cancel",
        "metadata": {"family_id": str(family.id)},
    }
    if sub.stripe_customer_id:
        checkout_args["customer"] = sub.stripe_customer_id
    else:
        checkout_args["customer_email"] = current_user.email

    try:
        checkout_session = stripe.checkout.Session.create(**checkout_args)
    except Exception as e:
        msg = getattr(e, "user_message", None) or str(e)
        app.logger.error("Stripe checkout error: %s", msg)
        flash(f"Stripe checkout failed: {msg}", "error")
        return redirect(url_for("plans"))
    return redirect(checkout_session.url, code=303)


@app.route("/billing/portal", methods=["POST"])
@login_required
def billing_portal():
    family = _require_parent()
    if not isinstance(family, Family):
        return family
    if not stripe.api_key:
        flash("Stripe is not configured.", "error")
        return redirect(url_for("plans"))
    sub = Subscription.query.filter_by(family_id=family.id).first()
    if not sub or not sub.stripe_customer_id:
        flash("No active subscription found.", "error")
        return redirect(url_for("plans"))
    try:
        portal_session = stripe.billing_portal.Session.create(
            customer=sub.stripe_customer_id,
            return_url=(request.url_root.rstrip("/") or _resolve_app_domain()) + "/plans",
        )
    except Exception as e:
        msg = getattr(e, "user_message", None) or str(e)
        app.logger.error("Stripe portal error: %s", msg)
        flash(f"Stripe portal failed: {msg}", "error")
        return redirect(url_for("plans"))
    return redirect(portal_session.url, code=303)


@app.route("/billing/success")
@login_required
def billing_success():
    session_id = request.args.get("session_id")
    if session_id and stripe.api_key:
        try:
            checkout_session = stripe.checkout.Session.retrieve(session_id)
            family_id = checkout_session.get("metadata", {}).get("family_id")
            subscription_id = checkout_session.get("subscription")
            customer_id = checkout_session.get("customer")
            try:
                family_id = int(family_id)
            except (TypeError, ValueError):
                family_id = None
            if family_id and subscription_id:
                sub = Subscription.query.filter_by(family_id=family_id).first()
                if sub:
                    sub.stripe_customer_id = customer_id
                    sub.stripe_subscription_id = subscription_id
                    sub.status = "active"
                    db.session.commit()
        except Exception:
            flash("Payment received, but we couldn't verify it yet.", "error")
            return redirect(url_for("dashboard"))
    flash("Premium activated. Welcome!", "success")
    return redirect(url_for("dashboard"))


@app.route("/billing/cancel")
@login_required
def billing_cancel():
    flash("Checkout canceled.", "error")
    return redirect(url_for("plans"))


@app.route("/stripe/webhook", methods=["POST"])
def stripe_webhook():
    if not STRIPE_WEBHOOK_SECRET:
        return "", 400
    payload = request.data
    sig_header = request.headers.get("Stripe-Signature")
    try:
        event = stripe.Webhook.construct_event(payload, sig_header, STRIPE_WEBHOOK_SECRET)
    except Exception:
        return "", 400

    event_type = event["type"]
    data_object = event["data"]["object"]

    if event_type == "checkout.session.completed":
        family_id = data_object.get("metadata", {}).get("family_id")
        subscription_id = data_object.get("subscription")
        customer_id = data_object.get("customer")
        try:
            family_id = int(family_id)
        except (TypeError, ValueError):
            family_id = None
        if family_id:
            sub = Subscription.query.filter_by(family_id=family_id).first()
            if sub:
                sub.stripe_customer_id = customer_id
                sub.stripe_subscription_id = subscription_id
                sub.status = "active"
                db.session.commit()
    elif event_type == "customer.subscription.updated":
        subscription_id = data_object.get("id")
        status = data_object.get("status")
        current_period_end = data_object.get("current_period_end")
        sub = Subscription.query.filter_by(stripe_subscription_id=subscription_id).first()
        if sub:
            sub.status = status
            if current_period_end:
                sub.current_period_end = datetime.utcfromtimestamp(current_period_end)
            db.session.commit()
    elif event_type == "customer.subscription.deleted":
        subscription_id = data_object.get("id")
        sub = Subscription.query.filter_by(stripe_subscription_id=subscription_id).first()
        if sub:
            sub.status = "canceled"
            db.session.commit()

    return "", 200


@app.route("/debug/stripe")
@login_required
def debug_stripe():
    env_key = os.environ.get("STRIPE_SECRET_KEY", "")
    key_type = "missing"
    if env_key.startswith("sk_live"):
        key_type = "live"
    elif env_key.startswith("sk_test"):
        key_type = "test"
    return {
        "stripe_api_key_loaded": bool(stripe.api_key),
        "env_key_present": bool(env_key),
        "env_key_type": key_type,
        "app_domain": _resolve_app_domain(),
        "price_present": bool(STRIPE_PRICE_MONTHLY),
    }


@app.route("/healthz")
def healthz():
    return {"status": "ok", "time": datetime.utcnow().isoformat() + "Z"}, 200


# --- Bootstrap DB ---
with app.app_context():
    if os.environ.get("RESET_DB") == "1":
        db.drop_all()
    db.create_all()


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=not IS_PRODUCTION,
    )

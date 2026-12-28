from flask import Flask, abort, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import os
import secrets
import smtplib
import ssl
import psycopg2
import psycopg2.extras
from dotenv import load_dotenv
from geo_location import add_hop_locations
from route_trace import run_manual_traceroute

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY') or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('FLASK_COOKIE_SECURE', 'false').lower() == 'true',
)

# פרטי ההתחברות ל-PostgreSQL (עדכן את הסיסמה שלך כאן)
DB_HOST = "localhost"
DB_NAME = "pufferfish_db"
DB_USER = "postgres"
DB_PASS = ""

DB_HOST = os.getenv('DB_HOST', DB_HOST)
DB_NAME = os.getenv('DB_NAME', DB_NAME)
DB_USER = os.getenv('DB_USER', DB_USER)
DB_PASS = os.getenv('DB_PASS', DB_PASS)

ADMIN_USERNAME = os.getenv('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.getenv('ADMIN_PASSWORD', '')

APP_BASE_URL = os.getenv('APP_BASE_URL', 'http://127.0.0.1:5000').rstrip('/')
MAIL_SERVER = os.getenv('MAIL_SERVER', '')
MAIL_PORT = int(os.getenv('MAIL_PORT', '587'))
MAIL_USERNAME = os.getenv('MAIL_USERNAME', '')
MAIL_PASSWORD = os.getenv('MAIL_PASSWORD', '')
MAIL_FROM = os.getenv('MAIL_FROM', '')
MAIL_USE_TLS = os.getenv('MAIL_USE_TLS', 'true').lower() == 'true'
MAIL_USE_SSL = os.getenv('MAIL_USE_SSL', 'false').lower() == 'true'

def get_db_connection():
    conn = psycopg2.connect(
        host=DB_HOST,
        database=DB_NAME,
        user=DB_USER,
        password=DB_PASS
    )
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS "user" (
            id SERIAL PRIMARY KEY,
            username VARCHAR(80) UNIQUE NOT NULL,
            email VARCHAR(120) UNIQUE NOT NULL,
            password_hash VARCHAR(200) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute(
        'ALTER TABLE "user" ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT TRUE'
    )
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS email_verification (
            user_id INTEGER PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
            token_hash VARCHAR(64) NOT NULL UNIQUE,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    cursor.close()
    conn.close()

init_db()


def get_csrf_token():
    token = session.get('csrf_token')
    if not token:
        token = secrets.token_hex(32)
        session['csrf_token'] = token
    return token


def validate_csrf():
    submitted = request.form.get('csrf_token', '')
    expected = session.get('csrf_token', '')
    if not expected or not secrets.compare_digest(submitted, expected):
        abort(400, description='Invalid or missing CSRF token.')


def create_verification_token(cursor, user_id):
    token = secrets.token_urlsafe(32)
    cursor.execute(
        '''
        INSERT INTO email_verification (user_id, token_hash, expires_at)
        VALUES (%s, %s, %s)
        ON CONFLICT (user_id) DO UPDATE
        SET token_hash = EXCLUDED.token_hash,
            expires_at = EXCLUDED.expires_at,
            created_at = CURRENT_TIMESTAMP
        ''',
        (
            user_id,
            hashlib.sha256(token.encode('utf-8')).hexdigest(),
            datetime.now(timezone.utc) + timedelta(hours=24),
        ),
    )
    return token


def send_verification_email(email, token):
    if not MAIL_SERVER or not MAIL_FROM:
        raise RuntimeError('MAIL_SERVER and MAIL_FROM must be configured.')
    if MAIL_USE_TLS and MAIL_USE_SSL:
        raise RuntimeError('Configure either MAIL_USE_TLS or MAIL_USE_SSL, not both.')
    if bool(MAIL_USERNAME) != bool(MAIL_PASSWORD):
        raise RuntimeError('Configure both MAIL_USERNAME and MAIL_PASSWORD, or neither.')

    verification_url = f"{APP_BASE_URL}{url_for('verify_email', token=token)}"
    message = EmailMessage()
    message['Subject'] = 'Verify your RouteTrace email'
    message['From'] = MAIL_FROM
    message['To'] = email
    message.set_content(
        'Please verify your email address by opening this link:\n\n'
        f'{verification_url}\n\n'
        'This link expires in 24 hours. If you did not create this account, '
        'you can ignore this email.'
    )

    if MAIL_USE_SSL:
        smtp = smtplib.SMTP_SSL(
            MAIL_SERVER,
            MAIL_PORT,
            timeout=10,
            context=ssl.create_default_context(),
        )
    else:
        smtp = smtplib.SMTP(MAIL_SERVER, MAIL_PORT, timeout=10)

    with smtp:
        if MAIL_USE_TLS:
            smtp.starttls(context=ssl.create_default_context())
        if MAIL_USERNAME:
            smtp.login(MAIL_USERNAME, MAIL_PASSWORD)
        smtp.send_message(message)


@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    success = session.pop('auth_notice', None)
    csrf_token = get_csrf_token()
    show_resend = False
    if request.method == 'POST':
        validate_csrf()
        identifier = request.form.get('identifier')
        password = request.form.get('password')
        
        conn = get_db_connection()
        cursor = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cursor.execute('SELECT * FROM "user" WHERE username = %s OR email = %s', (identifier, identifier))
        user = cursor.fetchone()
        cursor.close()
        conn.close()
        
        if user and check_password_hash(user['password_hash'], password):
            if not user['email_verified']:
                error = 'Please verify your email before logging in.'
                show_resend = True
            else:
                session['user_id'] = user['id']
                session['username'] = user['username']
                return redirect(url_for('dashboard'))
        else:
            error = 'Invalid username, email, or password.'
            
    return render_template(
        'auth.html',
        mode='login',
        error=error,
        success=success,
        show_resend=show_resend,
        csrf_token=csrf_token,
    )

@app.route('/home')
def home():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    csrf_token = get_csrf_token()
    if request.method == 'POST':
        validate_csrf()
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        if len(username) < 3 or len(username) > 80:
            error = 'Username must be between 3 and 80 characters.'
        elif (
            len(email) > 120
            or email.count('@') != 1
            or any(c.isspace() for c in email)
        ):
            error = 'Please enter a valid email address.'
        elif len(password) < 8:
            error = 'Password must be at least 8 characters.'
        elif password != confirm_password:
            error = 'Passwords do not match.'
        else:
            conn = get_db_connection()
            cursor = conn.cursor()
            try:
                hashed_password = generate_password_hash(password)
                cursor.execute(
                    'INSERT INTO "user" (username, email, password_hash, email_verified) '
                    'VALUES (%s, %s, %s, FALSE) RETURNING id',
                    (username, email, hashed_password),
                )
                user_id = cursor.fetchone()[0]
                token = create_verification_token(cursor, user_id)
                conn.commit()
            except psycopg2.errors.UniqueViolation:
                conn.rollback()
                error = 'Username or email already exists.'
            else:
                try:
                    send_verification_email(email, token)
                    session['auth_notice'] = (
                        'Account created. Check your email for the verification link.'
                    )
                except (OSError, RuntimeError, ValueError, smtplib.SMTPException):
                    app.logger.exception('Could not send verification email.')
                    session['auth_notice'] = (
                        'Your account was created, but the verification email could not '
                        'be sent. Please try resending it.'
                    )
                return redirect(url_for('login'))
            finally:
                cursor.close()
                conn.close()
                
    return render_template(
        'auth.html',
        mode='register',
        error=error,
        csrf_token=csrf_token,
    )


@app.route('/verify/<token>', methods=['GET', 'POST'])
def verify_email(token):
    if request.method == 'GET':
        return render_template(
            'verify_email.html',
            token=token,
            csrf_token=get_csrf_token(),
        )

    validate_csrf()
    token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            '''
            DELETE FROM email_verification
            WHERE token_hash = %s AND expires_at > CURRENT_TIMESTAMP
            RETURNING user_id
            ''',
            (token_hash,),
        )
        verification = cursor.fetchone()
        if verification:
            cursor.execute(
                'UPDATE "user" SET email_verified = TRUE WHERE id = %s',
                (verification[0],),
            )
            conn.commit()
        else:
            conn.rollback()
    finally:
        cursor.close()
        conn.close()

    if verification:
        session['auth_notice'] = 'Email verified. You can now log in.'
    else:
        session['auth_notice'] = 'That verification link is invalid or has expired.'
    return redirect(url_for('login'))


@app.route('/resend-verification', methods=['GET', 'POST'])
def resend_verification():
    csrf_token = get_csrf_token()
    if request.method == 'POST':
        validate_csrf()
        email = request.form.get('email', '').strip().lower()
        conn = get_db_connection()
        cursor = conn.cursor()
        token = None
        try:
            cursor.execute(
                'SELECT id, email_verified FROM "user" WHERE email = %s FOR UPDATE',
                (email,),
            )
            user = cursor.fetchone()
            if user and not user[1]:
                cursor.execute(
                    '''
                    SELECT created_at FROM email_verification
                    WHERE user_id = %s
                    ''',
                    (user[0],),
                )
                previous_token = cursor.fetchone()
                can_resend = (
                    not previous_token
                    or previous_token[0] < datetime.now(timezone.utc) - timedelta(minutes=1)
                )
                if can_resend:
                    token = create_verification_token(cursor, user[0])
            conn.commit()
        finally:
            cursor.close()
            conn.close()

        if token:
            try:
                send_verification_email(email, token)
            except (OSError, RuntimeError, ValueError, smtplib.SMTPException):
                app.logger.exception('Could not resend verification email.')
        return render_template(
            'resend_verification.html',
            csrf_token=csrf_token,
            message='If that address has an unverified account, a verification email will be sent shortly.',
        )

    return render_template('resend_verification.html', csrf_token=csrf_token)

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    traceroute_results = []
    target_host = None
    error = None
    
    if request.method == 'POST':
        validate_csrf()
        target_host = request.form.get('target', '').strip()
        if target_host:
            trace_results = run_manual_traceroute(target_host)
            if trace_results and trace_results[0]['ip'].startswith('Error:'):
                error = trace_results[0]['ip'].removeprefix('Error: ').strip()
            else:
                traceroute_results = add_hop_locations(trace_results)
        
    return render_template(
        'dashboard.html',
        username=session['username'],
        results=traceroute_results,
        target=target_host,
        error=error,
        csrf_token=get_csrf_token(),
    )

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    error = None
    csrf_token = get_csrf_token()
    if request.method == 'POST':
        validate_csrf()
        username = request.form.get('username')
        password = request.form.get('password')
        if not ADMIN_PASSWORD:
            error = 'Admin access is not configured. Set ADMIN_PASSWORD in the server environment.'
        elif secrets.compare_digest(username or '', ADMIN_USERNAME) and secrets.compare_digest(password or '', ADMIN_PASSWORD):
            session['is_admin'] = True
            return redirect(url_for('admin_dashboard'))
        elif ADMIN_PASSWORD:
            error = 'Invalid admin credentials.'
    return render_template('admin_login.html', error=error, csrf_token=csrf_token)

@app.route('/admin')
def admin_dashboard():
    if not session.get('is_admin'):
        return redirect(url_for('admin_login'))
    
    conn = get_db_connection()
    cursor = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cursor.execute('SELECT * FROM "user"')
    raw_users = cursor.fetchall()
    cursor.close()
    conn.close()
    
    users = []
    for u in raw_users:
        user_data = dict(u)
        if isinstance(user_data['created_at'], str):
            try:
                user_data['created_at'] = datetime.strptime(user_data['created_at'], '%Y-%m-%d %H:%M:%S')
            except ValueError:
                pass
        users.append(user_data)

    return render_template('admin.html', users=users, csrf_token=get_csrf_token())

@app.route('/admin/delete/<int:user_id>', methods=['POST'])
def admin_delete_user(user_id):
    if not session.get('is_admin'):
        return redirect(url_for('admin_login'))
    validate_csrf()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM "user" WHERE id = %s', (user_id,))
    conn.commit()
    cursor.close()
    conn.close()
    return redirect(url_for('admin_dashboard'))

if __name__ == '__main__':
    app.run(debug=os.getenv('FLASK_DEBUG', 'false').lower() == 'true')
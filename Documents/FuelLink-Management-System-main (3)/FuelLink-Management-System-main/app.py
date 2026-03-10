import hashlib
import random
import secrets
import string
import time
from flask import Flask, request, jsonify, render_template, session, redirect, url_for, flash
from werkzeug.utils import secure_filename
import psycopg2
from psycopg2 import Error
from datetime import datetime, timedelta
import qrcode
import io
import base64
from functools import wraps
import os
import re
import bcrypt
import jwt
import uuid
import json
from pprint import pprint
from flask import Blueprint
from flask_wtf.csrf import CSRFError

app = Flask(__name__)
app.secret_key = "ThabangDreyDikotope780822"

# JWT configuration
JWT_SECRET_KEY = "your-secret-key-change-this-in-production"
JWT_ALGORITHM = "HS256"
JWT_ACCESS_TOKEN_EXPIRE_MINUTES = 30
JWT_REFRESH_TOKEN_EXPIRE_DAYS = 7

# Database configuration
DB_HOST = "localhost"
DB_NAME = "FuelLink_DB"
DB_USER = "postgres"
DB_PASS = "Bigsmoke@1"

# PayFast Configuration
PAYFAST_MERCHANT_ID = os.environ.get('PAYFAST_MERCHANT_ID') or 'your_merchant_id'
PAYFAST_MERCHANT_KEY = os.environ.get('PAYFAST_MERCHANT_KEY') or 'your_merchant_key'
PAYFAST_PASSPHRASE = os.environ.get('PAYFAST_PASSPHRASE') or 'your_passphrase'
PAYFAST_SANDBOX = True

# Google Maps API
GOOGLE_MAPS_API_KEY = os.environ.get('GOOGLE_MAPS_API_KEY') or 'your_google_maps_api_key'

# ---------------- Database Connection ---------------- #
def get_db_connection():
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASS
        )
        return conn
    except Exception as e:
        print(f"Error connecting to database: {e}")
        return render_template('db_error.html') or None
# ----------- Security Configuration -----------

SECURITY_CONFIG = {
    'MAX_LOGIN_ATTEMPTS': 50,
    'LOCKOUT_TIME': 900,                     # 15 minutes in seconds
    'SESSION_TIMEOUT': 1800,                  # 30 minutes in seconds
    'CSRF_ENABLED': True,
    'RATE_LIMIT_WINDOW': 60,                  # 1 minute
    'RATE_LIMIT_MAX': 10,                     # max requests per window
    'PASSWORD_MIN_LENGTH': 12,
    'PASSWORD_COMPLEXITY': True,
    'IP_WHITELIST': [],     # Add production IPs
    '2FA_EXPIRY': 600,                        # 10 minutes in seconds
    'REMEMBER_ME_DAYS': 7,
    'SESSION_REFRESH': True,
}
# Rate limiting store (in-memory — use Redis in production)
rate_limit_store = {}
# ----------- Session Management -----------

def validate_session():
    """Validate session integrity."""
    if 'admin_id' not in session:
        return False
    if 'session_start' in session:
        session_age = time.time() - session['session_start']
        if session_age > SECURITY_CONFIG['SESSION_TIMEOUT']:
            return False
    expected_fingerprint = hashlib.sha256(
        f"{session.get('admin_id')}{request.user_agent.string}{request.remote_addr}".encode()
    ).hexdigest()
    if session.get('fingerprint') != expected_fingerprint:
        return False
    return True

def generate_session_fingerprint():
    """Generate session fingerprint."""
    fingerprint_data = f"{session.get('admin_id')}{request.user_agent.string}{request.remote_addr}"
    return hashlib.sha256(fingerprint_data.encode()).hexdigest()

def refresh_session():
    """Refresh session start time on activity."""
    if SECURITY_CONFIG['SESSION_REFRESH'] and 'session_start' in session:
        session['session_start'] = time.time()

# ---------------- Helper functions and routes for customers, drivers, and admins will go here ----------------
def hash_password(password):
    """Hash a password using bcrypt"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed):
    """Check if password matches the hashed version"""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except Exception as e:
        print(f"Error checking password: {e}")
        return False
def check_rate_limit(ip_address, endpoint):
    """Implement rate limiting."""
    if ip_address in SECURITY_CONFIG['IP_WHITELIST']:
        return True
    current_time = time.time()
    key = f"{ip_address}:{endpoint}"
    if key not in rate_limit_store:
        rate_limit_store[key] = []
    rate_limit_store[key] = [t for t in rate_limit_store[key]
                             if current_time - t < SECURITY_CONFIG['RATE_LIMIT_WINDOW']]
    if len(rate_limit_store[key]) >= SECURITY_CONFIG['RATE_LIMIT_MAX']:
        return False
    rate_limit_store[key].append(current_time)
    return True

def check_login_attempts(username, ip_address):
    """Check if user/IP is locked out."""
    try:
        conn = get_db_connection()
        if not conn:
            return True, "OK"
        cursor = conn.cursor()
        cursor.execute("""
            SELECT COUNT(*) FROM failed_login_attempts 
            WHERE username = %s AND attempt_time > NOW() - INTERVAL '1 second' * %s
        """, (username, SECURITY_CONFIG['LOCKOUT_TIME']))
        user_attempts = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM failed_login_attempts 
            WHERE ip_address = %s AND attempt_time > NOW() - INTERVAL '1 second' * %s
        """, (ip_address, SECURITY_CONFIG['LOCKOUT_TIME']))
        ip_attempts = cursor.fetchone()[0]

        cursor.close()
        conn.close()

        if user_attempts >= SECURITY_CONFIG['MAX_LOGIN_ATTEMPTS']:
            return False, f"Account locked. Too many failed attempts. Try again in {SECURITY_CONFIG['LOCKOUT_TIME']//60} minutes."
        if ip_attempts >= SECURITY_CONFIG['MAX_LOGIN_ATTEMPTS'] * 2:
            return False, "IP address blocked. Too many failed attempts."
        return True, "OK"

    except Exception as e:
        print(f"WARNING: check_login_attempts failed: {e}")
        return True, "OK"

def log_failed_attempt(username, ip_address, user_agent):
    """Log failed login attempt."""
    try:
        conn = get_db_connection()
        if not conn:
            return
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO failed_login_attempts (username, ip_address, user_agent)
            VALUES (%s, %s, %s)
        """, (username, ip_address, user_agent))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"WARNING: Could not log failed attempt: {e}")

def generate_csrf_token():
    """Generate and store CSRF token in session."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def verify_csrf_token(token):
    """Verify CSRF token against session."""
    if not token:
        return False
    stored = session.get('csrf_token')
    if not stored:
        return False
    return secrets.compare_digest(stored, token)

def generate_2fa_token():
    """Generate secure 6-digit 2FA token."""
    return str(random.randint(100000, 999999))

def is_valid_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def login_required(f):
    """Decorator to require login for certain routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'customer_id' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('customer_login'))
        return f(*args, **kwargs)
    return decorated_function

def generate_verification_token():
    """Generate a random verification token"""
    return secrets.token_urlsafe(32)

def generate_password_reset_token():
    """Generate a password reset token"""
    return secrets.token_hex(32)

def validate_date_format(date_str):
    """Validate date format YYYY-MM-DD"""
    try:
        datetime.strptime(date_str, '%Y-%m-%d')
        return True
    except ValueError:
        return False

def validate_driver_age(dob):
    """Validate driver is at least 21 years old"""
    birth_date = datetime.strptime(dob, '%Y-%m-%d')
    age = (datetime.now() - birth_date).days // 365
    return age >= 21

def validate_license_expiry(expiry_date_str):
    """Validate license expiry date"""
    expiry_date = datetime.strptime(expiry_date_str, '%Y-%m-%d')
    return expiry_date > datetime.now()

def validate_prdp_expiry(expiry_date_str):
    """Validate PRDP expiry date"""
    expiry_date = datetime.strptime(expiry_date_str, '%Y-%m-%d')
    return expiry_date > datetime.now()

def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def save_uploaded_file(file, driver_id, document_type):
    """Save uploaded file and return file path"""
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        unique_filename = f"{driver_id}_{document_type}_{timestamp}_{filename}"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        
        # Create driver-specific directory
        driver_dir = os.path.join(app.config['UPLOAD_FOLDER'], str(driver_id))
        os.makedirs(driver_dir, exist_ok=True)
        
        # Save file
        file.save(file_path)
        
        return {
            'file_path': file_path,
            'file_name': unique_filename,
            'original_name': filename
        }
    return None

def create_notification(user_id, user_type, title, message, notification_type='info', metadata=None):
    """Create a notification for user"""
    conn = get_db_connection()
    if not conn:
        return None
    
    try:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO notifications (user_id, user_type, title, message, type, metadata)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING notification_id
        """, (user_id, user_type, title, message, notification_type, json.dumps(metadata) if metadata else None))
        
        notification_id = cursor.fetchone()[0]
        conn.commit()
        cursor.close()
        conn.close()
        
        return notification_id
    except Exception as e:
        print(f"Error creating notification: {e}")
        if conn:
            conn.rollback()
        return None

#---------------- Helper functions end here ----------------

#---------------- General Routes ---------------- #

@app.route('/db_error')
def db_error():
    return render_template('db_error.html', current_year=datetime.now().year)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/drive_and_earn')
def drive_and_earn():
    return render_template('drive_and_earn.html')   
  
@app.route('/how-it-works')
def how_it_works():
    return render_template('how-it-works.html')

@app.route('/pricing')
def pricing():
    return render_template('pricing.html')

@app.route('/get_started')
def get_started():
    return render_template('get-started.html')
@app.route('/choose-plan')
def choose_plan():
    return render_template('choose_membership.html')

# ---------------- Customer Routes ---------------- #
@app.route('/customer_login', methods=['GET', 'POST'])
def customer_login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        remember_me = request.form.get('remember') == 'on'
        
        # Validate inputs
        if not email or not password:
            flash('Please fill in all fields.', 'error')
            return render_template('/customer/customer_login.html')
        
        if not is_valid_email(email):
            flash('Please enter a valid email address.', 'error')
            return render_template('/customer/customer_login.html')
        
        # Database connection
        conn = get_db_connection()
        if not conn:
            flash('Database connection error. Please try again later.', 'error')
            return render_template('/customer/customer_login.html')
        
        try:
            cursor = conn.cursor()
            
            # Check if customer exists and is active
            cursor.execute("""
                SELECT customer_id, first_name, last_name, email, password_hash, is_active 
                FROM customers 
                WHERE email = %s
            """, (email,))
            
            customer = cursor.fetchone()
            
            if customer and customer[5]:  # is_active
                customer_id, first_name, last_name, email, password_hash, is_active = customer
                
                # Verify password
                if check_password(password, password_hash):
                    # Update last login
                    cursor.execute("""
                        UPDATE customers 
                        SET last_login = %s 
                        WHERE customer_id = %s
                    """, (datetime.now(), customer_id))
                    conn.commit()
                    
                    # Set session variables
                    session['customer_id'] = customer_id
                    session['customer_email'] = email
                    session['customer_name'] = f"{first_name} {last_name}"
                    session['customer_first_name'] = first_name
                    
                    # Set session permanence for remember me
                    if remember_me:
                        session.permanent = True
                        app.permanent_session_lifetime = timedelta(days=30)
                    else:
                        session.permanent = False
                    
                    flash('Login successful! Welcome back.', 'success')
                    return redirect(url_for('customer_dashboard'))
                else:
                    flash('Invalid email or password. Please try again.', 'error')
            else:
                if customer and not customer[5]:  # Account inactive
                    flash('Your account has been deactivated. Please contact support.', 'error')
                else:
                    flash('Invalid email or password. Please try again.', 'error')
                    
        except Exception as e:
            print(f"Login error: {e}")
            flash('An error occurred during login. Please try again.', 'error')
        finally:
            cursor.close()
            conn.close()
    
    return render_template('/customer/customer_login.html')

@app.route('/customer_register', methods=['GET', 'POST'])
def customer_register():
    if request.method == 'POST':
        first_name = request.form.get('first_name', '').strip()
        last_name = request.form.get('last_name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        phone = request.form.get('phone', '').strip()
        address = request.form.get('address', '').strip()
        city = request.form.get('city', '').strip()
        state = request.form.get('state', '').strip()
        zip_code = request.form.get('zip_code', '').strip()
        plan = request.form.get('plan', 'standard').strip()
        
        # Validate inputs
        errors = []
        if not all([first_name, last_name, email, password, confirm_password]):
            errors.append('All fields are required.')
        
        if not is_valid_email(email):
            errors.append('Please enter a valid email address.')
        
        if len(password) < 8:
            errors.append('Password must be at least 8 characters long.')
        
        if password != confirm_password:
            errors.append('Passwords do not match.')
        
        if errors:
            for error in errors:
                flash(error, 'error')
            return render_template('/customer/customer_register.html')
        
        # Database connection
        conn = get_db_connection()
        if not conn:
            flash('Database connection error. Please try again later.', 'error')
            return render_template('/customer/customer_register.html')
        
        try:
            cursor = conn.cursor()
            
            # Check if email already exists
            cursor.execute("SELECT customer_id FROM customers WHERE email = %s", (email,))
            if cursor.fetchone():
                flash('Email address already registered. Please use a different email or login.', 'error')
                return render_template('/customer/customer_register.html')
            
            # Hash password
            password_hash = hash_password(password)
            
            # Insert new customer
            cursor.execute("""
    INSERT INTO customers 
    (first_name, last_name, email, password_hash, phone, address, city, state, zip_code, created_at, plan_type) 
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
""", (first_name, last_name, email, password_hash, phone, address, city, state, zip_code, datetime.now(), plan))
            
            conn.commit()
            flash('Registration successful! Please login to your account.', 'success')
            return redirect(url_for('customer_login'))
            
        except Exception as e:
            print(f"Registration error: {e}")
            flash('An error occurred during registration. Please try again.', 'error')
        finally:
            cursor.close()
            conn.close()
    
    return render_template('/customer/customer_register.html')

@app.route('/customer_dashboard')
@login_required
def customer_dashboard():
    # Check if customer is logged in
    if 'customer_id' not in session:
        return redirect(url_for('customer_login'))

    # Get customer data from database
    conn = get_db_connection()
    if not conn:
        flash('Database connection error.', 'error')
        return redirect(url_for('customer_login'))
    
    try:
        cursor = conn.cursor()
        
        # Get customer profile with premium info
        cursor.execute("""
            SELECT first_name, last_name, email, phone, address, city, state, 
                   zip_code, plan_type, created_at, premium_since, 
                   free_deliveries_used, free_deliveries_reset
            FROM customers 
            WHERE customer_id = %s
        """, (session['customer_id'],))
        
        customer = cursor.fetchone()
        
        if not customer:
            session.clear()
            flash('Customer profile not found.', 'error')
            return redirect(url_for('customer_logout'))
        
        # Get current datetime
        now = datetime.now()
        today = now.date()

        # Get customer's vehicles
        cursor.execute("""
            SELECT vehicle_id, vehicle_name, vehicle_type, fuel_type, tank_capacity, is_default
            FROM customer_vehicles 
            WHERE customer_id = %s AND is_active = TRUE
            ORDER BY is_default DESC, created_at DESC
        """, (session['customer_id'],))
        
        vehicles = cursor.fetchall()
        
        # Get recent orders with driver info
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity, 
                   o.total_amount, o.status, o.delivery_address, 
                   o.created_at, o.scheduled_time, o.is_free_delivery,
                   d.first_name, d.last_name, d.rating
            FROM orders o
            LEFT JOIN drivers d ON o.driver_id = d.driver_id
            WHERE o.customer_id = %s 
            ORDER BY o.created_at DESC 
            LIMIT 10
        """, (session['customer_id'],))
        
        orders = cursor.fetchall()
        
        # Get dashboard stats
        cursor.execute("""
            SELECT 
                COUNT(*) AS total_orders,
                COALESCE(SUM(total_amount), 0) AS total_spent,
                COALESCE(SUM(quantity), 0) AS total_fuel,
                COUNT(CASE WHEN status = 'delivered' THEN 1 END) AS delivered_orders,
                COUNT(CASE WHEN status = 'pending' THEN 1 END) AS pending_orders,
                COUNT(CASE WHEN status = 'in_progress' THEN 1 END) AS active_orders
            FROM orders 
            WHERE customer_id = %s;
        """, (session['customer_id'],))
        
        stats = cursor.fetchone()
        
        # Get customer addresses
        cursor.execute("""
            SELECT address_id, address_type, address_line1, address_line2, 
                   city, province, postal_code, is_default
            FROM customer_addresses
            WHERE customer_id = %s
            ORDER BY is_default DESC, created_at DESC
        """, (session['customer_id'],))
        addresses = cursor.fetchall()

        # Get customer preferences
        cursor.execute("""
            SELECT enable_price_alerts, enable_autofill, enable_ads,
                   favorite_fuel_type, preferred_delivery_time
            FROM customer_preferences
            WHERE customer_id = %s
        """, (session['customer_id'],))
        
        preferences = cursor.fetchone()

        # Check if premium customer needs free deliveries reset
        free_deliveries_used = 0
        if customer[8] == 'premium':  # plan_type
            reset_date = customer[12]  # free_deliveries_reset
            
            if reset_date and today > reset_date:
                # Reset free deliveries at start of new month
                next_month = today.replace(day=28) + timedelta(days=4)
                next_reset = next_month.replace(day=1)
                
                cursor.execute("""
                    UPDATE customers 
                    SET free_deliveries_used = 0, free_deliveries_reset = %s
                    WHERE customer_id = %s
                """, (next_reset, session['customer_id']))
                conn.commit()
                free_deliveries_used = 0
            else:
                free_deliveries_used = customer[11] or 0

        # Prepare data for template
        customer_data = {
            'first_name': customer[0],
            'last_name': customer[1],
            'email': customer[2],
            'phone': customer[3],
            'address': customer[4],
            'city': customer[5],
            'state': customer[6],
            'zip_code': customer[7],
            'plan': customer[8],
            'member_since': customer[9].strftime('%B %Y') if customer[9] else 'Recently',
            'premium_since': customer[10].strftime('%B %Y') if customer[10] else None,
            'free_deliveries_used': free_deliveries_used,
            'free_deliveries_left': 5 - free_deliveries_used if customer[8] == 'premium' else 0
        }
    
        vehicles_data = []
        for vehicle in vehicles:
            vehicles_data.append({
                'id': vehicle[0],
                'name': vehicle[1],
                'type': vehicle[2],
                'fuel_type': vehicle[3],
                'tank_capacity': vehicle[4],
                'is_default': vehicle[5]
            })
        
        orders_data = []
        for order in orders:
            orders_data.append({
                'id': order[0],
                'order_number': order[1],
                'fuel_type': order[2],
                'quantity': float(order[3]) if order[3] else 0,
                'total_amount': float(order[4]) if order[4] else 0,
                'status': order[5],
                'delivery_address': order[6],
                'created_at': order[7].strftime('%d %b %Y, %H:%M') if order[7] else '',
                'scheduled_time': order[8].strftime('%d %b %Y, %H:%M') if order[8] else '',
                'is_free_delivery': order[9],
                'driver_name': f"{order[10]} {order[11]}" if order[10] else 'Not assigned',
                'driver_rating': float(order[12]) if order[12] else None
            })
        
        addresses_data = []
        for address in addresses:
            addresses_data.append({
                'id': address[0],
                'name': address[1],
                'line1': address[2],
                'line2': address[3],
                'city': address[4],
                'state': address[5],
                'zip_code': address[6],
                'is_default': address[7],
                'full_address': f"{address[2]}, {address[4]}, {address[5]} {address[6]}"
            })
        
        preferences_data = {
            'price_alerts': preferences[0] if preferences else False,
            'autofill': preferences[1] if preferences else True,
            'ads': preferences[2] if preferences else True,
            'favorite_fuel': preferences[3] if preferences else None,
            'preferred_time': preferences[4] if preferences else None
        } if preferences else None
        
        # Create dashboard stats with default values
        if stats:
            dashboard_stats = {
                'total_orders': stats[0] if stats[0] is not None else 0,
                'total_spent': float(stats[1]) if stats[1] is not None else 0.0,
                'total_fuel': float(stats[2]) if stats[2] is not None else 0.0,
                'delivered_orders': stats[3] if stats[3] is not None else 0,
                'pending_orders': stats[4] if stats[4] is not None else 0,
                'active_orders': stats[5] if stats[5] is not None else 0
            }
        else:
            dashboard_stats = {
                'total_orders': 0,
                'total_spent': 0.0,
                'total_fuel': 0.0,
                'delivered_orders': 0,
                'pending_orders': 0,
                'active_orders': 0
            }
        
        # Update session with latest data
        if customer_data:
            session['customer_first_name'] = customer_data['first_name']
            session['customer_name'] = f"{customer_data['first_name']} {customer_data['last_name']}"
            session['customer_plan'] = customer_data['plan']
        
        return render_template('/customer/customer_dashboard.html',
                             customer=customer_data,
                             now=now,
                             vehicles=vehicles_data,
                             recent_orders=orders_data,
                             addresses=addresses_data,
                             preferences=preferences_data,
                             stats=dashboard_stats)
        
    except Exception as e:
        print(f"Dashboard error: {str(e)}")
        import traceback
        traceback.print_exc()
        flash('Error loading dashboard data. Please try again.', 'error')
        
        # Create empty/default data for error template
        error_data = {
            'customer': None,
            'now': datetime.now(),
            'vehicles': [],
            'recent_orders': [],
            'addresses': [],
            'preferences': None,
            'stats': {
                'total_orders': 0,
                'total_spent': 0.0,
                'total_fuel': 0.0,
                'delivered_orders': 0,
                'pending_orders': 0,
                'active_orders': 0
            }
        }
        return render_template('/customer/customer_dashboard.html', **error_data)
    finally:
        if 'cursor' in locals():
            cursor.close()
        if conn:
            conn.close()

@app.route('/api/customer/login', methods=['POST'])
def api_customer_login():
    """API endpoint for AJAX login"""
    data = request.get_json()
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    
    if not email or not password:
        return jsonify({'success': False, 'message': 'Please fill in all fields.'})
    
    if not is_valid_email(email):
        return jsonify({'success': False, 'message': 'Please enter a valid email address.'})
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'success': False, 'message': 'Database connection error.'})
    
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT customer_id, first_name, last_name, email, password_hash, is_active 
            FROM customers 
            WHERE email = %s
        """, (email,))
        
        customer = cursor.fetchone()
        
        if customer and customer[5]:  # is_active
            customer_id, first_name, last_name, email, password_hash, is_active = customer
            
            if check_password(password, password_hash):
                # Update last login
                cursor.execute("UPDATE customers SET last_login = %s WHERE customer_id = %s", 
                             (datetime.now(), customer_id))
                conn.commit()
                
                # Set session
                session['customer_id'] = customer_id
                session['customer_email'] = email
                session['customer_name'] = f"{first_name} {last_name}"
                session['customer_first_name'] = first_name
                
                return jsonify({
                    'success': True, 
                    'message': 'Login successful!', 
                    'redirect': url_for('customer_dashboard')
                })
        
        return jsonify({'success': False, 'message': 'Invalid email or password.'})
        
    except Exception as e:
        print(f"API Login error: {e}")
        return jsonify({'success': False, 'message': 'An error occurred during login.'})
    finally:
        cursor.close()
        conn.close()
@app.route('/api/customer/vehicles/add-vehicle', methods=['POST'])
@login_required
def api_customer_addvehicle():
    """Add or update customer vehicle"""
    # Check if customer is logged in
    if 'customer_id' not in session:
        return jsonify({'success': False, 'message': 'Please log in first.'})
    
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'No data provided.'})
    
    # Extract address data
    vehicleName = data.get('vehicleName', '').strip()
    vehicleType = data.get('vehicleType', '').strip()
    vehicleFuelType = data.get('vehicleFuelType', '').strip()
    tankCapacity = data.get('tankCapacity')
    license_plate = data.get('license_plate', '').strip()
    setAsDefault = data.get('setAsDefault', False)
    
    # Validate required fields
    # if not vehicleName or not license_plate or not vehicleFuelType or not vehicleType:
    #     return jsonify({'success': False, 'message': 'Please fill in all required fields.'})
    
    # Convert tankCapacity to float or set to None if empty
    if tankCapacity == '':
        tankCapacity = None
    else:
        try:
            tankCapacity = float(tankCapacity)
        except ValueError:
            return jsonify({'success': False, 'message': 'Tank capacity must be a number.'})
    
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database connection error.'})
        
        cursor = conn.cursor()
        
        # If this is set as default, update other vehicles to not default
        if setAsDefault:
            cursor.execute("""
                UPDATE customer_vehicles 
                SET is_default = FALSE 
                WHERE customer_id = %s
            """, (session['customer_id'],))
        
        # Check if address with same details already exists
        cursor.execute("""
            SELECT vehicle_id FROM customer_vehicles
            WHERE customer_id = %s 
            AND vehicle_name = %s  
        """, (session['customer_id'], vehicleName))
        
        existing_vehicle = cursor.fetchone()
        
        if existing_vehicle:
            # Update existing vehicles
            cursor.execute("""
                UPDATE customer_vehicles
                SET vehicle_name = %s, 
                    vehicle_type = %s,
                    fuel_type = %s,
                    tank_capacity = %s,
                    is_default = %s,
                WHERE customer_id = %s
            """, (vehicleName, vehicleType, vehicleFuelType, tankCapacity, setAsDefault))
            
            message = 'Vehicle updated successfully.'
        else:
            # Insert new address
            cursor.execute("""
            INSERT INTO customer_vehicles 
            (customer_id, vehicle_name, vehicle_type, fuel_type, tank_capacity, is_default)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (session['customer_id'], vehicleName, vehicleType, vehicleFuelType, tankCapacity, setAsDefault))
            message = 'Vehicle added successfully.'
        
        conn.commit()
        
        return jsonify({
            'success': True, 
            'message': message
        })
        
    except Exception as e:
        print(f"Vehicle API error: {str(e)}")
        import traceback
        traceback.print_exc()
        
        # Rollback if connection exists
        if conn:
            conn.rollback()
            
        return jsonify({
            'success': False, 
            'message': 'An error occurred while saving the Vehicle.'
        })
    finally:
        # Safely close cursor and connection
        if cursor:
            cursor.close()
        if conn:
            conn.close()

@app.route('/api/customer/vehicles/set-default', methods=['POST'])
@login_required
def set_default_vehicle():
    data = request.get_json()
    vehicle_id = data.get('vehicle_id')
    
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        
        # First, set all vehicles to not default
        cursor.execute("""
            UPDATE customer_vehicles 
            SET is_default = FALSE 
            WHERE customer_id = %s
        """, (session['customer_id'],))
        
        # Then set the selected vehicle as default
        cursor.execute("""
            UPDATE customer_vehicles 
            SET is_default = TRUE 
            WHERE vehicle_id = %s AND customer_id = %s
        """, (vehicle_id, session['customer_id']))
        
        conn.commit()
        return jsonify({'success': True, 'message': 'Default vehicle updated successfully'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/customer/orders/create', methods=['POST'])
@login_required
def create_order():
    try:
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['vehicle_id', 'fuel_type', 'quantity', 'address_id']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'success': False, 'message': f'{field} is required'}), 400
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Get customer details
        cursor.execute("""
            SELECT plan_type, free_deliveries_used 
            FROM customers 
            WHERE customer_id = %s
        """, (session['customer_id'],))
        
        customer = cursor.fetchone()
        if not customer:
            return jsonify({'success': False, 'message': 'Customer not found'}), 404
        
        plan_type, free_deliveries_used = customer
        
        # Get vehicle details
        cursor.execute("""
            SELECT vehicle_name, fuel_type, tank_capacity 
            FROM customer_vehicles 
            WHERE vehicle_id = %s AND customer_id = %s
        """, (data['vehicle_id'], session['customer_id']))
        
        vehicle = cursor.fetchone()
        if not vehicle:
            return jsonify({'success': False, 'message': 'Vehicle not found'}), 404
        
        # Get address details
        cursor.execute("""
            SELECT address_line1, address_line2, city, province, postal_code 
            FROM customer_addresses 
            WHERE address_id = %s AND customer_id = %s
        """, (data['address_id'], session['customer_id']))
        
        address = cursor.fetchone()
        if not address:
            return jsonify({'success': False, 'message': 'Address not found'}), 404
        
        delivery_address = f"{address[0]}, {address[1] or ''}, {address[2]}, {address[3]} {address[4]}".strip()
        
        # Calculate prices
        fuel_prices = {
            'petrol_93': 18.50,
            'petrol_95': 19.00,
            'diesel': 18.00
        }
        
        unit_price = fuel_prices.get(data['fuel_type'], 19.00)
        fuel_cost = data['quantity'] * unit_price
        
        # Calculate delivery fee
        delivery_fee = 0 if plan_type == 'premium' and free_deliveries_used < 5 else 50
        is_free_delivery = (delivery_fee == 0)
        
        # Calculate priority fee
        priority_fee = 20 if data.get('is_priority', False) and plan_type == 'premium' else 0
        is_priority = (priority_fee > 0)
        
        total_amount = fuel_cost + delivery_fee + priority_fee
        
        # Generate order number
        order_number = f"ORD-{int(datetime.now().timestamp())}"
        
        # Insert order
        cursor.execute("""
            INSERT INTO orders 
            (customer_id, order_number, vehicle_id, fuel_type, quantity, unit_price, fuel_total, total_amount, delivery_address, delivery_instructions, payment_method, status, is_free_delivery, delivery_fee, is_priority, scheduled_time)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING order_id
        """, (
            session['customer_id'], 
            order_number, 
            data['vehicle_id'], 
            data['fuel_type'], 
            data['quantity'], 
            unit_price, 
            fuel_cost,         # added this to fill 'fuel_total'
            total_amount,      # added this to fill 'total_amount'
            delivery_address, 
            data.get('instructions', ''),
            data.get('payment_method', 'wallet'), 
            'pending',
            is_free_delivery, 
            delivery_fee, 
            is_priority, 
            data.get('scheduled_time')
        ))
        
        # Now retrieve the order_id safely
        order_id = cursor.fetchone()[0]
        conn.commit()

        # Update free deliveries count for premium customers
        if is_free_delivery:
            cursor.execute("""
                UPDATE customers 
                SET free_deliveries_used = free_deliveries_used + 1
                WHERE customer_id = %s
            """, (session['customer_id'],))
        
        conn.commit()
        
        # Create notification for order placement
        create_notification(
            session['customer_id'],
            'customer',
            'Order Placed Successfully',
            f'Your order #{order_number} has been placed successfully.',
            'success',
            {'order_id': order_id, 'order_number': order_number}
        )
        
        return jsonify({
            'success': True, 
            'message': 'Order created successfully',
            'order_number': order_number,
            'order_id': order_id,
            'total_amount': total_amount
        })
        
    except Exception as e:
        print(f"Create order error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
@app.route('/api/customer/orders/active', methods=['GET'])
@login_required
def get_active_orders():
    """Get active orders for customer"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.status, o.delivery_address,
                   o.created_at, o.scheduled_time, o.is_free_delivery,
                   d.first_name, d.last_name, d.phone, d.rating,
                   v.vehicle_name, v.vehicle_type
            FROM orders o
            LEFT JOIN drivers d ON o.driver_id = d.driver_id
            LEFT JOIN customer_vehicles v ON o.vehicle_id = v.vehicle_id
            WHERE o.customer_id = %s 
            AND o.status IN ('pending', 'accepted', 'en_route', 'arrived')
            ORDER BY 
                CASE 
                    WHEN o.status = 'en_route' THEN 1
                    WHEN o.status = 'arrived' THEN 2
                    WHEN o.status = 'accepted' THEN 3
                    WHEN o.status = 'pending' THEN 4
                END,
                o.created_at DESC
        """, (session['customer_id'],))
        
        orders = cursor.fetchall()
        
        orders_data = []
        for order in orders:
            orders_data.append({
                'id': order[0],
                'order_number': order[1],
                'fuel_type': order[2],
                'quantity': float(order[3]) if order[3] else 0,
                'total_amount': float(order[4]) if order[4] else 0,
                'status': order[5],
                'delivery_address': order[6],
                'created_at': order[7].strftime('%d %b %Y, %H:%M') if order[7] else '',
                'scheduled_time': order[8].strftime('%d %b %Y, %H:%M') if order[8] else '',
                'is_free_delivery': order[9],
                'driver_name': f"{order[10]} {order[11]}" if order[10] else 'Not assigned',
                'driver_phone': order[12],
                'driver_rating': float(order[13]) if order[13] else None,
                'vehicle_name': order[14],
                'vehicle_type': order[15]
            })
        
        return jsonify({
            'success': True,
            'orders': orders_data,
            'count': len(orders_data)
        })
        
    except Exception as e:
        print(f"Get active orders error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
@app.route('/api/customer/orders/history', methods=['GET'])
@login_required
def get_order_history():
    """Get order history for customer"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        offset = (page - 1) * per_page
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Get total count
        cursor.execute("""
            SELECT COUNT(*) FROM orders 
            WHERE customer_id = %s
        """, (session['customer_id'],))
        
        total = cursor.fetchone()[0]
        
        # Get orders
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.status, o.delivery_address,
                   o.created_at, o.delivered_at, o.is_free_delivery,
                   d.first_name, d.last_name, d.rating
            FROM orders o
            LEFT JOIN drivers d ON o.driver_id = d.driver_id
            WHERE o.customer_id = %s 
            ORDER BY o.created_at DESC
            LIMIT %s OFFSET %s
        """, (session['customer_id'], per_page, offset))
        
        orders = cursor.fetchall()
        
        orders_data = []
        for order in orders:
            orders_data.append({
                'id': order[0],
                'order_number': order[1],
                'fuel_type': order[2],
                'quantity': float(order[3]) if order[3] else 0,
                'total_amount': float(order[4]) if order[4] else 0,
                'status': order[5],
                'delivery_address': order[6],
                'created_at': order[7].strftime('%d %b %Y, %H:%M') if order[7] else '',
                'delivered_at': order[8].strftime('%d %b %Y, %H:%M') if order[8] else '',
                'is_free_delivery': order[9],
                'driver_name': f"{order[10]} {order[11]}" if order[10] else 'Not assigned',
                'driver_rating': float(order[12]) if order[12] else None
            })
        
        return jsonify({
            'success': True,
            'orders': orders_data,
            'total': total,
            'page': page,
            'per_page': per_page,
            'total_pages': (total + per_page - 1) // per_page
        })
        
    except Exception as e:
        print(f"Get order history error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
@app.route('/api/customer/addresses', methods=['POST'])
@login_required
def api_customer_addresses():
    """Add or update customer address"""
    # Check if customer is logged in
    if 'customer_id' not in session:
        return jsonify({'success': False, 'message': 'Please log in first.'})
    
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'No data provided.'})
    
    # Extract address data
    address_type = data.get('address_type', '').strip()
    address_line1 = data.get('address_line1', '').strip()
    address_line2 = data.get('address_line2', '').strip()
    city = data.get('city', '').strip()
    province = data.get('province', '').strip()
    postal_code = data.get('postal_code', '').strip()
    is_default = data.get('is_default', False)
    
    # Validate required fields
    if not address_type or not address_line1 or not city or not province or not postal_code:
        return jsonify({'success': False, 'message': 'Please fill in all required fields.'})
    
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database connection error.'})
        
        cursor = conn.cursor()
        
        # If this is set as default, update other addresses to not default
        if is_default:
            cursor.execute("""
                UPDATE customer_addresses 
                SET is_default = FALSE 
                WHERE customer_id = %s
            """, (session['customer_id'],))
        
        # Check if address with same details already exists
        cursor.execute("""
            SELECT address_id FROM customer_addresses 
            WHERE customer_id = %s 
            AND address_line1 = %s 
            AND city = %s 
            AND postal_code = %s
        """, (session['customer_id'], address_line1, city, postal_code))
        
        existing_address = cursor.fetchone()
        
        if existing_address:
            # Update existing address
            cursor.execute("""
                UPDATE customer_addresses 
                SET address_type = %s, 
                    address_line2 = %s, 
                    province = %s,
                    is_default = %s,
                    updated_at = NOW()
                WHERE address_id = %s
            """, (address_type, address_line2, province, is_default, existing_address[0]))
            
            message = 'Address updated successfully.'
        else:
            # Insert new address
            cursor.execute("""
                INSERT INTO customer_addresses 
                (customer_id, address_type, address_line1, address_line2, 
                 city, province, postal_code, is_default, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
            """, (session['customer_id'], address_type, address_line1, 
                  address_line2, city, province, postal_code, is_default))
            
            message = 'Address added successfully.'
        
        conn.commit()
        
        return jsonify({
            'success': True, 
            'message': message
        })
        
    except Exception as e:
        print(f"Address API error: {str(e)}")
        import traceback
        traceback.print_exc()
        
        # Rollback if connection exists
        if conn:
            conn.rollback()
            
        return jsonify({
            'success': False, 
            'message': 'An error occurred while saving the address.'
        })
    finally:
        # Safely close cursor and connection
        if cursor:
            cursor.close()
        if conn:
            conn.close()
            
@app.route('/api/customer/upgrade', methods=['POST'])
@login_required
def upgrade_plan():
    """Upgrade customer to premium plan"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Check current plan
        cursor.execute("""
            SELECT plan_type FROM customers WHERE customer_id = %s
        """, (session['customer_id'],))
        
        current_plan = cursor.fetchone()[0]
        
        if current_plan == 'premium':
            return jsonify({'success': False, 'message': 'Already on premium plan'}), 400
        
        # Update to premium
        cursor.execute("""
            UPDATE customers 
            SET plan_type = 'premium', premium_since = %s,
                free_deliveries_used = 0, free_deliveries_reset = %s
            WHERE customer_id = %s
        """, (datetime.now(), datetime.now().date(), session['customer_id']))
        
        # Create subscription record
        cursor.execute("""
            INSERT INTO customer_subscriptions 
            (customer_id, plan_type, start_date, renewal_date)
            VALUES (%s, 'premium', %s, %s)
        """, (session['customer_id'], datetime.now().date(), 
              (datetime.now() + timedelta(days=30)).date()))
        
        # Create preferences for premium customer
        cursor.execute("""
            INSERT INTO customer_preferences 
            (customer_id, enable_price_alerts, enable_autofill, enable_ads)
            VALUES (%s, TRUE, TRUE, FALSE)
            ON CONFLICT (customer_id) DO UPDATE 
            SET enable_ads = FALSE
        """, (session['customer_id'],))
        
        conn.commit()
        
        # Update session
        session['customer_plan'] = 'premium'
        
        # Create notification
        create_notification(
            session['customer_id'],
            'customer',
            'Plan Upgraded to Premium',
            'Congratulations! You have successfully upgraded to Premium plan.',
            'success'
        )
        
        return jsonify({
            'success': True,
            'message': 'Successfully upgraded to Premium plan!',
            'plan': 'premium'
        })
        
    except Exception as e:
        print(f"Upgrade plan error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

@app.route('/customer_logout')
def customer_logout():
    session.clear()
    flash('You have been logged out successfully.', 'success')
    return redirect(url_for('customer_login'))

@app.route('/customer_forgot_password')
def customer_forgot_password():
    return render_template('/customer/customer_forgot_password.html')

# ---------------- Driver  ---------------- #
# Upload configuration
UPLOAD_FOLDER = 'static/uploads/drivers'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'pdf'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Create upload folder if it doesn't exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ---------------- Authentication Decorators ---------------- #
def login_required(f):
    """Decorator to require customer login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'customer_id' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('customer_login'))
        return f(*args, **kwargs)
    return decorated_function

def driver_login_required(f):
    """Decorator to require driver login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'driver_id' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('driver_login'))
        return f(*args, **kwargs)
    return decorated_function

def driver_approved_required(f):
    """Decorator to require driver approval"""
    @wraps(f)
    @driver_login_required
    def decorated_function(*args, **kwargs):
        conn = get_db_connection()
        if not conn:
            flash('Database connection error.', 'error')
            return redirect(url_for('driver_logout'))
        
        try:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT is_approved, approval_status FROM drivers WHERE driver_id = %s
            """, (session['driver_id'],))
            
            driver = cursor.fetchone()
            cursor.close()
            conn.close()
            
            if not driver:
                flash('Driver not found.', 'error')
                return redirect(url_for('driver_logout'))
            
            is_approved, approval_status = driver
            
            if not is_approved:
                if approval_status == 'pending':
                    flash('Your account is pending approval. Please wait for admin approval.', 'warning')
                    return redirect(url_for('driver_dashboard'))
                elif approval_status == 'rejected':
                    flash('Your account has been rejected. Please contact support.', 'error')
                    return redirect(url_for('driver_logout'))
                else:
                    flash('Your account is not approved yet.', 'warning')
                    return redirect(url_for('driver_dashboard'))
            
            return f(*args, **kwargs)
        except Exception as e:
            print(f"Error checking driver approval: {e}")
            flash('Error checking account status.', 'error')
            return redirect(url_for('driver_dashboard'))
    return decorated_function

# ---------------- Driver Routes ---------------- #
@app.route('/driver_forgot_password')
def driver_forgot_password():
    return render_template('/driver/driver_forgot_password.html')
# Add this to driver dashboard route
@app.route('/driver_orders')
@driver_login_required
@driver_approved_required
def driver_orders():
    """Driver orders management page"""
    return render_template('/driver/driver_orders.html')

@app.route('/driver_register', methods=['GET', 'POST'])
def driver_register():
    if request.method == 'GET':
        return render_template('/driver/driver_register.html')
    
    if request.method == 'POST':
        conn = None
        cursor = None
        try:
            # Get form data
            first_name = request.form.get('first_name', '').strip()
            last_name = request.form.get('last_name', '').strip()
            email = request.form.get('email', '').strip().lower()
            password = request.form.get('password', '')
            confirm_password = request.form.get('confirm_password', '')
            phone = request.form.get('phone', '').strip()
            address = request.form.get('address', '').strip()
            city = request.form.get('city', '').strip()
            id_number = request.form.get('id_number', '').strip()
            dob = request.form.get('dob', '').strip()
            
            # Vehicle information
            vehicle_make = request.form.get('vehicle_make', '').strip()
            vehicle_model = request.form.get('vehicle_model', '').strip()
            vehicle_year = request.form.get('vehicle_year', '').strip()
            license_plate = request.form.get('license_plate', '').strip()
            vehicle_color = request.form.get('vehicle_color', '').strip()
            vehicle_type = request.form.get('vehicle_type', '').strip()
            driver_license = request.form.get('driver_license', '').strip()
            license_expiry = request.form.get('license_expiry', '').strip()
            prdp_number = request.form.get('prdp_number', '').strip()
            prdp_expiry = request.form.get('prdp_expiry', '').strip()
            
            # Agreements
            agree_terms = request.form.get('agree_terms') == 'true'
            agree_privacy = request.form.get('agree_privacy') == 'true'
            confirm_accuracy = request.form.get('confirm_accuracy') == 'true'
            
            # Validation
            errors = []
            
            # Required fields
            required_fields = [
                (first_name, 'First name'),
                (last_name, 'Last name'),
                (email, 'Email'),
                (password, 'Password'),
                (confirm_password, 'Confirm password'),
                (phone, 'Phone number'),
                (address, 'Address'),
                (city, 'City'),
                (id_number, 'ID number'),
                (dob, 'Date of birth'),
                (vehicle_make, 'Vehicle make'),
                (vehicle_model, 'Vehicle model'),
                (vehicle_year, 'Vehicle year'),
                (license_plate, 'License plate'),
                (vehicle_color, 'Vehicle color'),
                (vehicle_type, 'Vehicle type'),
                (driver_license, 'Driver license'),
                (license_expiry, 'License expiry'),
                (prdp_number, 'PRDP number'),
                (prdp_expiry, 'PRDP expiry')
            ]
            
            for field, field_name in required_fields:
                if not field:
                    errors.append(f'{field_name} is required')
            
            if errors:
                return jsonify({
                    'success': False,
                    'message': 'Please fill in all required fields.',
                    'errors': errors
                }), 400
            
            # Email validation
            if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
                errors.append('Please enter a valid email address')
            
            # Password validation
            if len(password) < 8:
                errors.append('Password must be at least 8 characters long')
            if not re.search(r'[A-Z]', password):
                errors.append('Password must contain at least one uppercase letter')
            if not re.search(r'[a-z]', password):
                errors.append('Password must contain at least one lowercase letter')
            if not re.search(r'[0-9]', password):
                errors.append('Password must contain at least one number')
            if password != confirm_password:
                errors.append('Passwords do not match')
            
            # Phone validation (South Africa)
            if not re.match(r'^(\+27|0)[6-8][0-9]{8}$', phone):
                errors.append('Please enter a valid South African phone number')
            
            # ID validation (South Africa - 13 digits)
            if not re.match(r'^[0-9]{13}$', id_number):
                errors.append('Please enter a valid 13-digit ID number')
            
            # Date validations
            if not validate_date_format(dob):
                errors.append('Invalid date of birth format (YYYY-MM-DD)')
            elif not validate_driver_age(dob):
                errors.append('You must be at least 21 years old to register')
            
            if not validate_date_format(license_expiry):
                errors.append('Invalid license expiry format (YYYY-MM-DD)')
            elif not validate_license_expiry(license_expiry):
                errors.append('Driver license has expired')
            
            if not validate_date_format(prdp_expiry):
                errors.append('Invalid PRDP expiry format (YYYY-MM-DD)')
            elif not validate_prdp_expiry(prdp_expiry):
                errors.append('PRDP has expired')
            
            # Agreement validation
            if not all([agree_terms, agree_privacy, confirm_accuracy]):
                errors.append('You must agree to all terms and confirm information accuracy')
            
            if errors:
                return jsonify({
                    'success': False,
                    'message': 'Validation failed',
                    'errors': errors
                }), 400
            
            conn = get_db_connection()
            if not conn:
                return jsonify({
                    'success': False,
                    'message': 'Database connection error'
                }), 500
            
            cursor = conn.cursor()
            
            # Check for existing records
            check_queries = [
                ('email', email, 'Email already registered'),
                ('phone', phone, 'Phone number already registered'),
                ('id_number', id_number, 'ID number already registered'),
                ('license_number', driver_license, 'Driver license already registered'),
                ('license_plate', license_plate, 'License plate already registered'),
                ('prdp_number', prdp_number, 'PRDP number already registered')
            ]
            
            for field, value, error_msg in check_queries:
                cursor.execute(f"SELECT driver_id FROM drivers WHERE {field} = %s", (value,))
                if cursor.fetchone():
                    return jsonify({
                        'success': False,
                        'message': error_msg
                    }), 400
            
            # Hash password
            password_hash = hash_password(password)
            
            # Generate verification token
            verification_token = generate_verification_token()
            
            # Insert driver
            cursor.execute("""
                INSERT INTO drivers (
                    first_name, last_name, email, password_hash, phone, address, city,
                    id_number, dob, vehicle_make, vehicle_model, vehicle_year,
                    license_plate, vehicle_color, vehicle_type, license_number,
                    license_expiry, prdp_number, prdp_expiry, verification_token,
                    is_active, is_approved, approval_status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING driver_id
            """, (
                first_name, last_name, email, password_hash, phone, address, city,
                id_number, dob, vehicle_make, vehicle_model, vehicle_year,
                license_plate, vehicle_color, vehicle_type, driver_license,
                license_expiry, prdp_number, prdp_expiry, verification_token,
                True, False, 'pending'
            ))
            
            driver_id = cursor.fetchone()[0]
            
            # Handle file uploads
            file_documents = [
                ('license_file', 'license'),
                ('registration_file', 'registration'),
                ('insurance_file', 'insurance'),
                ('address_proof_file', 'proof_of_address'),
                ('bank_proof_file', 'proof_of_account'),
                ('prdp_file', 'prdp')
            ]
            
            for file_field, doc_type in file_documents:
                if file_field in request.files:
                    file = request.files[file_field]
                    if file and file.filename != '':
                        file_info = save_uploaded_file(file, driver_id, doc_type)
                        if file_info:
                            cursor.execute("""
                                INSERT INTO driver_documents (
                                    driver_id, document_type, file_url, file_name
                                ) VALUES (%s, %s, %s, %s)
                            """, (driver_id, doc_type, file_info['file_path'], file_info['original_name']))
            
            # Add to approval queue
            cursor.execute("""
                INSERT INTO approval_queue (driver_id, submitted_at, status)
                VALUES (%s, %s, %s)
            """, (driver_id, datetime.now(), 'pending'))
            
            # Create driver preferences
            cursor.execute("""
                INSERT INTO driver_preferences (driver_id)
                VALUES (%s)
            """, (driver_id,))
            
            conn.commit()
            
            # Create notification for driver
            create_notification(
                driver_id,
                'driver',
                'Registration Successful',
                'Your driver registration has been submitted successfully. Please wait for admin approval.',
                'success'
            )
            
            # Create notifications for admins
            cursor.execute("SELECT admin_id FROM admin_users WHERE is_active = TRUE")
            admins = cursor.fetchall()
            for admin in admins:
                create_notification(
                    admin[0],
                    'admin',
                    'New Driver Registration',
                    f'New driver registration from {first_name} {last_name}. Please review.',
                    'info',
                    {'driver_id': driver_id, 'driver_name': f'{first_name} {last_name}'}
                )
            
            return jsonify({
                'success': True,
                'message': 'Registration successful! Your application is under review.',
                'driver_id': driver_id
            })
            
        except Exception as e:
            print(f"Registration error: {e}")
            import traceback
            error_traceback = traceback.format_exc()
            print(error_traceback)
            if conn:
                conn.rollback()
            return jsonify({
                'success': False,
                'message': f'Registration failed: {str(e)}',
                'error_details': str(e)
            }), 500
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

@app.route('/driver_login', methods=['GET', 'POST'])
def driver_login():
    if request.method == 'GET':
        return render_template('/driver/driver_login.html')
    
    if request.method == 'POST':
        conn = None
        cursor = None
        try:
            data = request.get_json() if request.is_json else request.form
            # Accept both 'email' and 'username' field names
            email = data.get('email') or data.get('username', '')
            email = email.strip().lower() if email else ''
            password = data.get('password', '')
            remember_me = data.get('rememberMe') or data.get('remember_me', 'false')
            remember_me = remember_me == 'true' or remember_me is True
            
            if not email or not password:
                return jsonify({
                    'success': False,
                    'message': 'Please enter both email and password'
                }), 400
            
            conn = get_db_connection()
            if not conn:
                return jsonify({
                    'success': False,
                    'message': 'Database connection error'
                }), 500
            
            cursor = conn.cursor()
            
            # Get driver with status (search by email or phone)
            cursor.execute("""
                SELECT driver_id, first_name, last_name, email, password_hash,
                       is_active, is_approved, approval_status, is_verified
                FROM drivers 
                WHERE email = %s OR phone = %s
            """, (email, email))
            
            driver = cursor.fetchone()
            
            if not driver:
                return jsonify({
                    'success': False,
                    'message': 'Invalid email or password'
                }), 401
            
            (driver_id, first_name, last_name, db_email, password_hash,
             is_active, is_approved, approval_status, is_verified) = driver
            
            # Check password
            if not check_password(password, password_hash):
                return jsonify({
                    'success': False,
                    'message': 'Invalid email or password'
                }), 401
            
            # Check if account is active
            if not is_active:
                return jsonify({
                    'success': False,
                    'message': 'Your account is deactivated. Please contact support.'
                }), 403
            
            # Check if email is verified
            if not is_verified:
                return jsonify({
                    'success': False,
                    'message': 'Please verify your email address first.'
                }), 403
            
            # Update last login
            cursor.execute("""
                UPDATE drivers 
                SET last_login = %s 
                WHERE driver_id = %s
            """, (datetime.now(), driver_id))
            
            # Update session
            session['driver_id'] = driver_id
            session['driver_email'] = db_email
            session['driver_name'] = f"{first_name} {last_name}"
            session['driver_first_name'] = first_name
            session['driver_is_verified'] = is_verified
            session['driver_is_approved'] = is_approved
            session['driver_approval_status'] = approval_status
            
            if remember_me:
                session.permanent = True
                app.permanent_session_lifetime = timedelta(days=30)
            
            conn.commit()
            
            # Create login notification
            create_notification(
                driver_id,
                'driver',
                'Login Successful',
                f'You logged in from {request.remote_addr}',
                'info'
            )
            
            return jsonify({
                'success': True,
                'message': 'Login successful',
                'redirect': url_for('driver_dashboard')
            })
            
        except Exception as e:
            print(f"Login error: {e}")
            return jsonify({
                'success': False,
                'message': 'Login failed. Please try again.'
            }), 500
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()
@app.route('/driver_dashboard')
@driver_login_required
def driver_dashboard():
    conn = None
    cursor = None
    
    try:
        driver_id = session['driver_id']
        
        conn = get_db_connection()
        if not conn:
            flash('Database connection error', 'error')
            # Redirect to logout or login instead of rendering without driver
            return redirect(url_for('driver_logout'))
        
        cursor = conn.cursor()
        
        # Get driver details
        cursor.execute("""
            SELECT d.*, 
                   (SELECT COUNT(*) FROM approval_queue WHERE driver_id = d.driver_id AND status = 'pending') as pending_review
            FROM drivers d 
            WHERE d.driver_id = %s
        """, (driver_id,))
        
        driver_data = cursor.fetchone()
        
        if not driver_data:
            flash('Driver not found', 'error')
            return redirect(url_for('driver_logout'))
        
        # Get column names
        colnames = [desc[0] for desc in cursor.description]
        driver_dict = dict(zip(colnames, driver_data))
        
        # Format driver data
        driver = {
            'id': driver_dict['driver_id'],
            'first_name': driver_dict['first_name'],
            'last_name': driver_dict['last_name'],
            'email': driver_dict['email'],
            'phone': driver_dict['phone'],
            'address': driver_dict['address'],
            'city': driver_dict['city'],
            'vehicle_make': driver_dict['vehicle_make'],
            'vehicle_model': driver_dict['vehicle_model'],
            'license_plate': driver_dict['license_plate'],
            'is_approved': driver_dict['is_approved'],
            'approval_status': driver_dict['approval_status'],
            'is_verified': driver_dict['is_verified'],
            'rating': float(driver_dict['rating']) if driver_dict['rating'] else 5.0,
            'total_earnings': float(driver_dict['total_earnings']) if driver_dict['total_earnings'] else 0.0,
            'account_balance': float(driver_dict['account_balance']) if driver_dict['account_balance'] else 0.0,
            'total_deliveries': driver_dict['total_deliveries'] or 0,
            'pending_review': driver_dict['pending_review'] or 0
        }
        
        # Initialize empty lists
        active_orders_data = []
        recent_deliveries_data = []
        stats = {
            'today_earnings': 0.0,
            'weekly_earnings': 0.0,
            'total_earnings': driver['total_earnings'],
            'total_deliveries': driver['total_deliveries']
        }
        
        if driver['is_approved']:
            # Get active orders
            cursor.execute("""
                SELECT o.order_id, o.fuel_type, o.quantity,
                       o.total_amount, o.delivery_address, o.status, o.created_at
                FROM orders o
                WHERE o.driver_id = %s AND o.status IN ('pending', 'accepted', 'en_route')
                ORDER BY o.created_at DESC
                LIMIT 10
            """, (driver_id,))
            
            active_orders = cursor.fetchall()
            print(f"DEBUG: Driver {driver_id} has {len(active_orders) if active_orders else 0} active orders")
            
            # Format active orders
            for order in active_orders:
                active_orders_data.append({
                    'id': order[0],
                    'fuel_type': order[1],
                    'quantity': float(order[2]) if order[2] else 0,
                    'total_amount': float(order[3]) if order[3] else 0,
                    'delivery_address': order[4],
                    'status': order[5],
                    'created_at': order[6].strftime('%Y-%m-%d %H:%M') if order[6] else ''
                })
            
            # Get recent deliveries
            cursor.execute("""
                SELECT o.order_id, o.fuel_type, o.quantity,
                       o.total_amount, o.delivery_address, o.status, 
                       o.created_at, o.delivered_at
                FROM orders o
                WHERE o.driver_id = %s AND o.status = 'delivered'
                ORDER BY o.delivered_at DESC
                LIMIT 10
            """, (driver_id,))
            
            recent_deliveries = cursor.fetchall()
            
            # Format recent deliveries
            for delivery in recent_deliveries:
                recent_deliveries_data.append({
                    'id': delivery[0],
                    'fuel_type': delivery[1],
                    'quantity': float(delivery[2]) if delivery[2] else 0,
                    'total_amount': float(delivery[3]) if delivery[3] else 0,
                    'delivery_address': delivery[4],
                    'status': delivery[5],
                    'created_at': delivery[6].strftime('%Y-%m-%d %H:%M') if delivery[6] else '',
                    'delivered_at': delivery[7].strftime('%Y-%m-%d %H:%M') if delivery[7] else ''
                })
            
            # Get today's earnings
            cursor.execute("""
                SELECT COALESCE(SUM(o.total_amount * 0.8), 0) as today_earnings
                FROM orders o
                WHERE o.driver_id = %s 
                  AND o.status = 'delivered' 
                  AND DATE(o.delivered_at) = CURRENT_DATE
            """, (driver_id,))
            
            today_result = cursor.fetchone()
            stats['today_earnings'] = float(today_result[0]) if today_result else 0.0
            
            # Get weekly earnings
            cursor.execute("""
                SELECT COALESCE(SUM(o.total_amount * 0.8), 0) as weekly_earnings
                FROM orders o
                WHERE o.driver_id = %s 
                  AND o.status = 'delivered' 
                  AND o.delivered_at >= CURRENT_DATE - INTERVAL '7 days'
            """, (driver_id,))
            
            weekly_result = cursor.fetchone()
            stats['weekly_earnings'] = float(weekly_result[0]) if weekly_result else 0.0
        
        # Get notifications (DB schema uses user_id + user_type)
        cursor.execute("""
            SELECT notification_id, title, message, type, is_read, created_at
            FROM notifications
            WHERE user_id = %s AND user_type = 'driver'
            ORDER BY created_at DESC
            LIMIT 10
        """, (driver_id,))
        
        notifications = cursor.fetchall()
        notifications_data = []
        for note in notifications:
            notifications_data.append({
                'id': note[0],
                'title': note[1],
                'message': note[2],
                'type': note[3],
                'is_read': note[4],
                'created_at': note[5].strftime('%Y-%m-%d %H:%M') if note[5] else ''
            })
        
        # Get available (unassigned) orders for drivers to accept
        available_orders_data = []
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.delivery_address, o.created_at, o.is_priority,
                   c.first_name, c.last_name
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
            WHERE o.driver_id IS NULL AND o.status = 'pending'
            ORDER BY o.is_priority DESC, o.created_at ASC
            LIMIT 20
        """)
        available_orders = cursor.fetchall()
        print(f"DEBUG: Driver {driver_id} (approved={driver.get('is_approved')}): Found {len(available_orders) if available_orders else 0} available pending orders")
        for o in available_orders:
            available_orders_data.append({
                'id': o[0],
                'order_number': o[1],
                'fuel_type': o[2],
                'quantity': float(o[3]) if o[3] else 0,
                'total_amount': float(o[4]) if o[4] else 0,
                'delivery_address': o[5],
                'created_at': o[6].strftime('%Y-%m-%d %H:%M') if o[6] else '',
                'is_priority': o[7],
                'customer_name': f"{o[8]} {o[9]}"
            })
        
        return render_template('/driver/driver_dashboard.html',
                             driver=driver,
                             active_orders=active_orders_data,
                             recent_deliveries=recent_deliveries_data,
                             stats=stats,
                             notifications=notifications_data,
                             available_orders=available_orders_data)
        
    except KeyError:
        # Session doesn't have driver_id
        flash('Session expired. Please login again.', 'error')
        return redirect(url_for('driver_login'))
        
    except Exception as e:
        print(f"Dashboard error: {e}")
        # Create a minimal driver object for template rendering
        minimal_driver = {
            'id': session.get('driver_id', 0),
            'first_name': session.get('driver_first_name', ''),
            'last_name': '',
            'email': session.get('driver_email', ''),
            'is_approved': session.get('driver_is_approved', False),
            'is_verified': session.get('driver_is_verified', False)
        }
        
        flash(f'Error loading dashboard: {str(e)}', 'error')
        return render_template('/driver/driver_dashboard.html',
                             driver=minimal_driver,
                             active_orders=[],
                             recent_deliveries=[],
                             stats={'today_earnings': 0.0, 'weekly_earnings': 0.0, 'total_earnings': 0.0, 'total_deliveries': 0},
                             notifications=[],
                             available_orders=[])
        
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
# ---------------- Driver API Endpoints ---------------- #
@app.route('/api/driver/update-online-status', methods=['POST'])
@driver_login_required
def update_online_status():
    """Update driver's online status"""
    try:
        data = request.get_json()
        is_online = data.get('is_online', False)
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Check if driver is approved
        cursor.execute("""
            SELECT is_approved FROM drivers WHERE driver_id = %s
        """, (session['driver_id'],))
        
        driver = cursor.fetchone()
        if not driver or not driver[0]:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Account not approved'}), 403
        
        # Update online status
        cursor.execute("""
            UPDATE drivers 
            SET is_online = %s, updated_at = %s
            WHERE driver_id = %s
        """, (is_online, datetime.now(), session['driver_id']))
        
        # Log location if going online
        if is_online:
            location_data = data.get('location', {})
            if location_data:
                cursor.execute("""
                    INSERT INTO driver_locations (driver_id, coordinates, address, battery_level, is_moving)
                    VALUES (%s, POINT(%s, %s), %s, %s, %s)
                """, (
                    session['driver_id'],
                    location_data.get('lat', 0),
                    location_data.get('lng', 0),
                    location_data.get('address', ''),
                    location_data.get('battery', 100),
                    False
                ))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': f'You are now {"online" if is_online else "offline"}'
        })
        
    except Exception as e:
        print(f"Update status error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
@app.route('/api/driver/available-orders', methods=['GET'])
@driver_login_required
@driver_approved_required
def get_available_orders():
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Get available orders (not assigned to any driver and pending)
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.delivery_address, o.created_at,
                   o.is_priority, c.first_name, c.last_name, c.phone,
                   v.vehicle_name, v.vehicle_type,
                   (SELECT COUNT(*) FROM orders WHERE customer_id = o.customer_id) as customer_order_count
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
            LEFT JOIN customer_vehicles v ON o.vehicle_id = v.vehicle_id
            WHERE o.driver_id IS NULL 
            AND o.status = 'pending'
            ORDER BY 
                o.is_priority DESC,
                o.created_at ASC
            LIMIT 20
        """)
        
        orders = cursor.fetchall()
        
        # Convert tuples to dictionaries using column names
        orders_data = []
        for order in orders:
            orders_data.append({
                'id': order[0],
                'order_number': order[1],
                'fuel_type': order[2],
                'quantity': float(order[3]) if order[3] else 0,
                'total_amount': float(order[4]) if order[4] else 0,
                'delivery_address': order[5],
                'created_at': order[6].strftime('%d %b %Y, %H:%M') if order[6] else '',
                'is_priority': order[7],
                'customer_name': f"{order[8]} {order[9]}",
                'customer_phone': order[10],
                'vehicle_name': order[11] or 'N/A',
                'vehicle_type': order[12] or 'N/A',
                'customer_order_count': order[13]
            })
        
        return jsonify({
            'success': True,
            'orders': orders_data,
            'count': len(orders_data)
        }), 200
        
    except Exception as e:
        print(f"Get available orders error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
        
    
@app.route('/api/driver/order-details/<int:order_id>', methods=['GET'])
@driver_login_required
@driver_approved_required
def get_order_details(order_id):
    """Get detailed order information for driver"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.delivery_address, o.delivery_instructions,
                   o.status, o.created_at, o.scheduled_time, o.is_free_delivery,
                   o.is_priority, c.first_name, c.last_name, c.phone, c.email,
                   v.vehicle_name, v.vehicle_type, v.fuel_type as vehicle_fuel_type,
                   v.tank_capacity, a.address_line1, a.address_line2, a.city,
                   a.province, a.postal_code
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
            LEFT JOIN customer_vehicles v ON o.vehicle_id = v.vehicle_id
            LEFT JOIN customer_addresses a ON o.delivery_address LIKE '%' || a.address_line1 || '%'
            WHERE o.order_id = %s
            LIMIT 1
        """, (order_id,))
        
        order = cursor.fetchone()
        
        if not order:
            return jsonify({'success': False, 'message': 'Order not found'}), 404
        
        order_data = {
            'id': order[0],
            'order_number': order[1],
            'fuel_type': order[2],
            'quantity': float(order[3]) if order[3] else 0,
            'total_amount': float(order[4]) if order[4] else 0,
            'delivery_address': order[5],
            'delivery_instructions': order[6],
            'status': order[7],
            'created_at': order[8].strftime('%d %b %Y, %H:%M') if order[8] else '',
            'scheduled_time': order[9].strftime('%d %b %Y, %H:%M') if order[9] else '',
            'is_free_delivery': order[10],
            'is_priority': order[11],
            'customer_name': f"{order[12]} {order[13]}",
            'customer_phone': order[14],
            'customer_email': order[15],
            'vehicle_name': order[16],
            'vehicle_type': order[17],
            'vehicle_fuel_type': order[18],
            'tank_capacity': order[19],
            'address_details': {
                'line1': order[20],
                'line2': order[21],
                'city': order[22],
                'state': order[23],
                'zip_code': order[24]
            } if order[20] else None
        }
        
        # Get delivery history
        cursor.execute("""
            SELECT status, notes, created_at 
            FROM delivery_history 
            WHERE order_id = %s 
            ORDER BY created_at DESC
        """, (order_id,))
        
        history = cursor.fetchall()
        history_data = []
        for h in history:
            history_data.append({
                'status': h[0],
                'notes': h[1],
                'created_at': h[2].strftime('%d %b %Y, %H:%M') if h[2] else ''
            })
        
        order_data['history'] = history_data
        
        return jsonify({
            'success': True,
            'order': order_data
        })
        
    except Exception as e:
        print(f"Get order details error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

@app.route('/debug/orders', methods=['GET'])
def debug_orders():
    """Debug endpoint to check all orders in database"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM orders")
        total_orders = cursor.fetchone()[0]
        
        cursor.execute("SELECT status, COUNT(*) as count FROM orders GROUP BY status")
        status_counts = cursor.fetchall()
        
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.status, o.driver_id, c.first_name, c.email
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
            WHERE o.status = 'pending' AND o.driver_id IS NULL
            LIMIT 20
        """)
        available_orders = cursor.fetchall()
        
        cursor.execute("SELECT driver_id, first_name, email, is_approved, is_active FROM drivers LIMIT 10")
        drivers = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'total_orders': total_orders,
            'status_breakdown': [{'status': s[0], 'count': s[1]} for s in status_counts],
            'pending_unassigned_orders': [{'id': o[0], 'number': o[1], 'status': o[2], 'driver_id': o[3], 'customer': o[4], 'email': o[5]} for o in available_orders],
            'drivers': [{'id': d[0], 'name': d[1], 'email': d[2], 'approved': d[3], 'active': d[4]} for d in drivers]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/debug/driver-data', methods=['GET'])
@driver_login_required
def debug_driver_data():
    """Debug endpoint to show what data is sent to driver dashboard"""
    try:
        driver_id = session['driver_id']
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Get driver info
        cursor.execute("SELECT driver_id, first_name, is_approved FROM drivers WHERE driver_id = %s", (driver_id,))
        driver = cursor.fetchone()
        
        # Get available orders
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.delivery_address, o.created_at, o.is_priority,
                   c.first_name, c.last_name
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
            WHERE o.driver_id IS NULL AND o.status = 'pending'
            ORDER BY o.is_priority DESC, o.created_at ASC
            LIMIT 20
        """)
        available_orders = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'driver': {
                'id': driver[0],
                'name': driver[1],
                'approved': driver[2]
            } if driver else None,
            'available_orders_count': len(available_orders) if available_orders else 0,
            'available_orders': [{
                'id': o[0],
                'order_number': o[1],
                'fuel_type': o[2],
                'quantity': float(o[3]) if o[3] else 0,
                'total_amount': float(o[4]) if o[4] else 0,
                'delivery_address': o[5],
                'created_at': o[6].strftime('%Y-%m-%d %H:%M') if o[6] else '',
                'is_priority': o[7],
                'customer_name': f"{o[8]} {o[9]}" if o[8] and o[9] else ""
            } for o in available_orders]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/driver/accept-order', methods=['POST'])
@driver_login_required
@driver_approved_required
def accept_order():
    """Accept an available order"""
    conn = None
    cursor = None
    try:
        data = request.get_json()
        order_id = data.get('order_id')
        driver_id = session['driver_id']

        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Verify the order is still available before updating
        cursor.execute("""
            UPDATE orders 
            SET driver_id = %s, status = 'accepted', accepted_at = %s, updated_at = %s
            WHERE order_id = %s AND status = 'pending' AND driver_id IS NULL
        """, (driver_id, datetime.now(), datetime.now(), order_id))
        
        if cursor.rowcount == 0:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Order no longer available'}), 400

        conn.commit()
        cursor.close()
        conn.close()
        return jsonify({'success': True, 'message': 'Order accepted and moved to Active Deliveries'}), 200
        
    except Exception as e:
        print(f"Accept order error: {e}")
        if cursor:
            cursor.close()
        if conn:
            conn.close()
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/driver/decline-order', methods=['POST'])
@driver_login_required
@driver_approved_required
def decline_order():
    """Decline an available order"""
    conn = None
    cursor = None
    try:
        data = request.get_json()
        order_id = data.get('order_id')
        driver_id = session['driver_id']

        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Log the decline action in a way that tracks it
        # (You can add a driver_declines table later if needed)
        # For now, we just don't allow assignment to this driver for a period
        
        # Verify the order still exists and is available
        cursor.execute("""
            SELECT driver_id, status FROM orders WHERE order_id = %s
        """, (order_id,))
        
        order = cursor.fetchone()
        if not order:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Order not found'}), 404
        
        # Order should still be unassigned
        if order[0] is not None or order[1] != 'pending':
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Order is no longer available'}), 400
        
        # Log the decline (optional - for analytics)
        try:
            cursor.execute("""
                INSERT INTO order_declines (order_id, driver_id, declined_at)
                VALUES (%s, %s, %s)
            """, (order_id, driver_id, datetime.now()))
            conn.commit()
        except Exception as e:
            # Table might not exist, which is fine - just log to console
            print(f"Note: Could not log decline: {e}")
        
        cursor.close()
        conn.close()
        return jsonify({'success': True, 'message': 'Order declined'}), 200
        
    except Exception as e:
        print(f"Decline order error: {e}")
        if cursor:
            cursor.close()
        if conn:
            conn.close()
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/driver/update-order-status', methods=['POST'])
@driver_login_required
@driver_approved_required
def update_order_status():
    """Update order status (en_route, delivered, etc.)"""
    try:
        data = request.get_json()
        order_id = data.get('order_id')
        status = data.get('status')
        notes = data.get('notes', '')
        
        if not order_id or not status:
            return jsonify({'success': False, 'message': 'Order ID and status required'}), 400
        
        valid_statuses = ['en_route', 'arrived', 'delivered', 'cancelled']
        if status not in valid_statuses:
            return jsonify({'success': False, 'message': 'Invalid status'}), 400
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Check if order belongs to driver
        cursor.execute("""
            SELECT driver_id, status, total_amount FROM orders WHERE order_id = %s
        """, (order_id,))
        
        order = cursor.fetchone()
        if not order:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Order not found'}), 404
        
        current_driver_id, current_status, total_amount = order
        
        if current_driver_id != session['driver_id']:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Not authorized'}), 403
        
        try:
            # Update order status
            if status == 'delivered':
                cursor.execute("""
                    UPDATE orders 
                    SET status = %s, delivered_at = %s, updated_at = %s
                    WHERE order_id = %s
                """, (status, datetime.now(), datetime.now(), order_id))
                
                # Create earning record (or update if already exists)
                driver_commission = float(total_amount) * 0.8  # 80% commission
                
                cursor.execute("""
                    INSERT INTO driver_earnings (driver_id, order_id, amount, commission_percentage, status)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (order_id) DO UPDATE SET
                        amount = excluded.amount,
                        status = 'pending'
                """, (session['driver_id'], order_id, driver_commission, 80.00, 'pending'))
                
                # Update driver's account balance
                cursor.execute("""
                    UPDATE drivers 
                    SET account_balance = account_balance + %s,
                        total_earnings = total_earnings + %s,
                        total_deliveries = total_deliveries + 1,
                        updated_at = %s
                    WHERE driver_id = %s
                """, (driver_commission, driver_commission, datetime.now(), session['driver_id']))
            else:
                cursor.execute("""
                    UPDATE orders 
                    SET status = %s, updated_at = %s
                    WHERE order_id = %s
                """, (status, datetime.now(), order_id))
            
            # Add to delivery history
            cursor.execute("""
                INSERT INTO delivery_history (order_id, driver_id, status, notes, created_at)
                VALUES (%s, %s, %s, %s, %s)
            """, (order_id, session['driver_id'], status, notes, datetime.now()))
            
            # Create notification
            create_notification(
                session['driver_id'],
                'driver',
                f'Order {status.replace("_", " ").title()}',
                f'Order #{order_id} status updated to {status}',
                'info',
                {'order_id': order_id, 'status': status}
            )
            
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({'success': True, 'message': f'Order status updated to {status}'})
            
        except Exception as inner_error:
            conn.rollback()
            cursor.close()
            conn.close()
            print(f"Database error during status update: {inner_error}")
            return jsonify({'success': False, 'message': f'Database error: {str(inner_error)}'}), 500
        
    except Exception as e:
        print(f"Update order status error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/update-location', methods=['POST'])
@driver_login_required
@driver_approved_required
def update_driver_location():
    """Update driver's current location"""
    try:
        data = request.get_json()
        lat = data.get('lat')
        lng = data.get('lng')
        address = data.get('address', '')
        battery = data.get('battery', 100)
        
        if lat is None or lng is None:
            return jsonify({'success': False, 'message': 'Location required'}), 400
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Check if driver is online
        cursor.execute("SELECT is_online FROM drivers WHERE driver_id = %s", (session['driver_id'],))
        driver = cursor.fetchone()
        
        if not driver or not driver[0]:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Driver is offline'}), 400
        
        # Insert location
        cursor.execute("""
            INSERT INTO driver_locations (driver_id, coordinates, address, battery_level, created_at)
            VALUES (%s, POINT(%s, %s), %s, %s, %s)
        """, (session['driver_id'], lat, lng, address, battery, datetime.now()))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Location updated'})
        
    except Exception as e:
        print(f"Update location error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/earnings', methods=['GET'])
@driver_login_required
@driver_approved_required
def get_driver_earnings():
    """Get driver's earnings history"""
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Get earnings summary
        cursor.execute("""
            SELECT 
                COALESCE(SUM(CASE WHEN status = 'paid' THEN amount ELSE 0 END), 0) as total_paid,
                COALESCE(SUM(CASE WHEN status = 'pending' THEN amount ELSE 0 END), 0) as pending_payout,
                COUNT(*) as total_transactions
            FROM driver_earnings 
            WHERE driver_id = %s
        """, (session['driver_id'],))
        
        summary = cursor.fetchone()
        
        # Get recent earnings
        cursor.execute("""
            SELECT e.earning_id, e.order_id, e.amount, e.commission_percentage,
                   e.status, e.payment_date, e.created_at,
                   o.order_number, o.fuel_type, o.quantity
            FROM driver_earnings e
            LEFT JOIN orders o ON e.order_id = o.order_id
            WHERE e.driver_id = %s
            ORDER BY e.created_at DESC
            LIMIT 20
        """, (session['driver_id'],))
        
        earnings = cursor.fetchall()
        
        # Format earnings
        earnings_data = []
        for earning in earnings:
            earnings_data.append({
                'id': earning[0],
                'order_id': earning[1],
                'amount': float(earning[2]) if earning[2] else 0,
                'commission': float(earning[3]) if earning[3] else 0,
                'status': earning[4],
                'payment_date': earning[5].strftime('%Y-%m-%d') if earning[5] else None,
                'created_at': earning[6].strftime('%Y-%m-%d %H:%M') if earning[6] else '',
                'order_number': earning[7],
                'fuel_type': earning[8],
                'quantity': float(earning[9]) if earning[9] else 0
            })
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'summary': {
                'total_paid': float(summary[0]) if summary[0] else 0,
                'pending_payout': float(summary[1]) if summary[1] else 0,
                'total_transactions': summary[2] or 0
            },
            'earnings': earnings_data
        })
        
    except Exception as e:
        print(f"Get earnings error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/request-payout', methods=['POST'])
@driver_login_required
@driver_approved_required
def request_payout():
    """Request a payout of earnings"""
    try:
        data = request.get_json()
        amount = data.get('amount')
        payment_method = data.get('payment_method', 'bank_transfer')
        
        if not amount or float(amount) <= 0:
            return jsonify({'success': False, 'message': 'Invalid amount'}), 400
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Get driver's available balance
        cursor.execute("SELECT account_balance FROM drivers WHERE driver_id = %s", (session['driver_id'],))
        driver = cursor.fetchone()
        
        if not driver:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Driver not found'}), 404
        
        available_balance = float(driver[0]) if driver[0] else 0
        
        if float(amount) > available_balance:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Insufficient balance'}), 400
        
        # Mark pending earnings as processing
        cursor.execute("""
            UPDATE driver_earnings 
            SET status = 'processing', payment_method = %s
            WHERE driver_id = %s AND status = 'pending'
            RETURNING SUM(amount)
        """, (payment_method, session['driver_id']))
        
        total_processing = cursor.fetchone()[0] or 0
        
        # Create notification
        create_notification(
            session['driver_id'],
            'driver',
            'Payout Requested',
            f'Payout of R{amount} requested via {payment_method}',
            'info',
            {'amount': amount, 'payment_method': payment_method}
        )
        
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': f'Payout request of R{amount} submitted successfully',
            'processing_amount': float(total_processing)
        })
        
    except Exception as e:
        print(f"Payout request error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/active-deliveries', methods=['GET'])
@driver_login_required
def get_active_deliveries():
    """Get active deliveries (accepted, en_route, arrived orders)"""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        # Must filter by session['driver_id'] AND active statuses
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.delivery_address, o.status, o.created_at,
                   c.first_name, c.last_name
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
            WHERE o.driver_id = %s 
            AND o.status IN ('accepted', 'en_route', 'arrived')
            ORDER BY o.created_at DESC
        """, (session['driver_id'],))
        
        orders = cursor.fetchall()
        
        orders_data = [{
            'id': o[0],
            'order_id': o[0],
            'order_number': o[1],
            'fuel_type': o[2],
            'quantity': float(o[3]) if o[3] else 0,
            'total_amount': float(o[4]) if o[4] else 0,
            'delivery_address': o[5],
            'status': o[6],
            'created_at': o[7].strftime('%Y-%m-%d %H:%M') if o[7] else '',
            'customer_name': f"{o[8]} {o[9]}" if o[8] and o[9] else 'Customer'
        } for o in orders]
        
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'deliveries': orders_data}), 200
        
    except Exception as e:
        print(f"Get active deliveries error: {e}")
        if cursor:
            cursor.close()
        if conn:
            conn.close()
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/delivery-history', methods=['GET'])
@driver_login_required
def get_delivery_history():
    """Get driver's delivery history with pagination"""
    try:
        page = request.args.get('page', 1, type=int)
        limit = 20
        offset = (page - 1) * limit
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        cursor.execute("""
            SELECT o.order_id, o.order_number, o.fuel_type, o.quantity,
                   o.total_amount, o.delivery_address, o.status, o.created_at, o.delivered_at
            FROM orders o
            WHERE o.driver_id = %s AND o.status = 'delivered'
            ORDER BY o.delivered_at DESC
            LIMIT %s OFFSET %s
        """, (session['driver_id'], limit, offset))
        
        orders = cursor.fetchall()
        orders_data = [{
            'id': o[0],
            'order_number': o[1],
            'fuel_type': o[2],
            'quantity': float(o[3]) if o[3] else 0,
            'total_amount': float(o[4]) if o[4] else 0,
            'delivery_address': o[5],
            'status': o[6],
            'created_at': o[7].strftime('%Y-%m-%d %H:%M') if o[7] else '',
            'delivered_at': o[8].strftime('%Y-%m-%d %H:%M') if o[8] else ''
        } for o in orders]
        
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'orders': orders_data, 'page': page})
    except Exception as e:
        print(f"Get delivery history error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/payment-methods', methods=['GET'])
@driver_login_required
def get_payment_methods():
    """Get driver's payment methods"""
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        cursor.execute("""
            SELECT payment_method_id, method_type, account_name, is_default, is_verified
            FROM payment_methods
            WHERE driver_id = %s
            ORDER BY is_default DESC
        """, (session['driver_id'],))
        
        methods = cursor.fetchall()
        methods_data = [{
            'id': m[0],
            'type': m[1],
            'account_name': m[2],
            'is_default': m[3],
            'is_verified': m[4]
        } for m in methods]
        
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'methods': methods_data})
    except Exception as e:
        print(f"Get payment methods error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/update-profile', methods=['POST'])
@driver_login_required
def update_driver_profile():
    """Update driver profile information"""
    try:
        data = request.get_json()
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE drivers 
            SET phone = %s, address = %s, city = %s
            WHERE driver_id = %s
        """, (data.get('phone'), data.get('address'), data.get('city'), session['driver_id']))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Profile updated successfully'})
    except Exception as e:
        print(f"Update profile error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/support-ticket', methods=['POST'])
@driver_login_required
def create_support_ticket():
    """Create support ticket"""
    try:
        data = request.get_json()
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO support_tickets (driver_id, subject, description, category, priority, status)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING ticket_id
        """, (session['driver_id'], data.get('subject'), data.get('description'), 
              data.get('category', 'general'), data.get('priority', 'medium'), 'open'))
        
        ticket_id = cursor.fetchone()[0]
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'ticket_id': ticket_id, 'message': 'Ticket created successfully'})
    except Exception as e:
        print(f"Create support ticket error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# ---------------- Logout Routes ---------------- #
@app.route('/driver_logout')
def driver_logout():
    """Logout driver"""
    session.pop('driver_id', None)
    session.pop('driver_email', None)
    session.pop('driver_name', None)
    session.pop('driver_first_name', None)
    session.pop('driver_is_verified', None)
    session.pop('driver_is_approved', None)
    session.pop('driver_approval_status', None)
    flash('Logged out successfully', 'success')
    return redirect(url_for('driver_login'))
# ---------------- Utility Routes ---------------- #
@app.route('/check-approval-status')
@driver_login_required
def check_approval_status():
    """Check driver's approval status"""
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        cursor.execute("""
            SELECT is_approved, approval_status, rejection_reason
            FROM drivers 
            WHERE driver_id = %s
        """, (session['driver_id'],))
        
        driver = cursor.fetchone()
        cursor.close()
        conn.close()
        
        if not driver:
            return jsonify({'success': False, 'message': 'Driver not found'}), 404
        
        is_approved, approval_status, rejection_reason = driver
        
        return jsonify({
            'success': True,
            'is_approved': is_approved,
            'approval_status': approval_status,
            'rejection_reason': rejection_reason
        })
        
    except Exception as e:
        print(f"Check approval error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/notifications', methods=['GET'])
@driver_login_required
def get_driver_notifications():
    """Get driver notifications"""
    try:
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT notification_id, title, message, type, is_read, created_at
            FROM notifications
            WHERE user_id = %s AND user_type = 'driver'
            ORDER BY created_at DESC
            LIMIT 50
        """, (session['driver_id'],))
        
        notifications = cursor.fetchall()
        
        notifications_data = []
        unread_count = 0
        for note in notifications:
            is_read = note[4]
            if not is_read:
                unread_count += 1
                
            notifications_data.append({
                'id': note[0],
                'title': note[1],
                'message': note[2],
                'type': note[3],
                'is_read': is_read,
                'created_at': note[5].strftime('%Y-%m-%d %H:%M') if note[5] else ''
            })
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'notifications': notifications_data,
            'unread_count': unread_count
        })
        
    except Exception as e:
        print(f"Get notifications error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/driver/mark-notification-read', methods=['POST'])
@driver_login_required
def mark_notification_read():
    """Mark notification as read"""
    try:
        data = request.get_json()
        notification_id = data.get('notification_id')
        
        if not notification_id:
            return jsonify({'success': False, 'message': 'Notification ID required'}), 400
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE notifications 
            SET is_read = TRUE 
            WHERE notification_id = %s AND user_id = %s AND user_type = 'driver'
        """, (notification_id, session['driver_id']))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Notification marked as read'})
        
    except Exception as e:
        print(f"Mark notification read error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# --------------- Driver API Endpoints for Dynamic Data --------------- #

@app.route('/api/driver/dashboard', methods=['GET'])
@driver_login_required
def api_driver_dashboard():
    """Get current driver dashboard data"""
    conn = None
    cursor = None
    try:
        driver_id = session['driver_id']
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        # Get driver details
        cursor.execute("""
            SELECT driver_id, first_name, last_name, email, phone, 
                   rating, total_earnings, account_balance, total_deliveries
            FROM drivers 
            WHERE driver_id = %s
        """, (driver_id,))
        
        driver = cursor.fetchone()
        if not driver:
            return jsonify({'success': False, 'message': 'Driver not found'}), 404
        
        driver_data = {
            'id': driver[0],
            'first_name': driver[1],
            'last_name': driver[2],
            'email': driver[3],
            'phone': driver[4],
            'rating': float(driver[5]) if driver[5] else 5.0,
            'total_earnings': float(driver[6]) if driver[6] else 0.0,
            'account_balance': float(driver[7]) if driver[7] else 0.0,
            'total_deliveries': driver[8] or 0
        }
        
        # Get today's earnings
        cursor.execute("""
            SELECT COALESCE(SUM(total_amount * 0.8), 0) 
            FROM orders 
            WHERE driver_id = %s AND status = 'delivered' AND DATE(delivered_at) = CURRENT_DATE
        """, (driver_id,))
        
        today_earnings = float(cursor.fetchone()[0] or 0)
        
        # Get weekly earnings
        cursor.execute("""
            SELECT COALESCE(SUM(total_amount * 0.8), 0) 
            FROM orders 
            WHERE driver_id = %s AND status = 'delivered' AND delivered_at >= CURRENT_DATE - INTERVAL '7 days'
        """, (driver_id,))
        
        weekly_earnings = float(cursor.fetchone()[0] or 0)
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'driver': driver_data,
            'stats': {
                'today_earnings': today_earnings,
                'weekly_earnings': weekly_earnings,
                'total_earnings': driver_data['total_earnings'],
                'total_deliveries': driver_data['total_deliveries']
            }
        })
    
    except Exception as e:
        print(f"Dashboard API error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

@app.route('/api/driver/active-orders', methods=['GET'])
@driver_login_required
def api_driver_active_orders():
    """Get active orders for current driver"""
    conn = None
    cursor = None
    try:
        driver_id = session['driver_id']
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT order_id, order_number, fuel_type, quantity, total_amount, 
                   delivery_address, status, created_at
            FROM orders 
            WHERE driver_id = %s AND status IN ('pending', 'accepted', 'en_route')
            ORDER BY created_at DESC
        """, (driver_id,))
        
        orders = cursor.fetchall()
        orders_data = []
        
        for order in orders:
            orders_data.append({
                'id': order[0],
                'order_number': order[1],
                'fuel_type': order[2],
                'quantity': float(order[3]) if order[3] else 0,
                'total_amount': float(order[4]) if order[4] else 0,
                'delivery_address': order[5],
                'status': order[6],
                'created_at': order[7].strftime('%Y-%m-%d %H:%M') if order[7] else ''
            })
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'orders': orders_data,
            'count': len(orders_data)
        })
    
    except Exception as e:
        print(f"Active orders API error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

@app.route('/api/driver/notifications', methods=['GET'])
@driver_login_required
def api_driver_notifications():
    """Get driver notifications"""
    conn = None
    cursor = None
    try:
        driver_id = session['driver_id']
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database error'}), 500
        
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT notification_id, title, message, is_read, created_at
            FROM notifications
            WHERE user_id = %s AND user_type = 'driver'
            ORDER BY created_at DESC
            LIMIT 20
        """, (driver_id,))
        
        notifications = cursor.fetchall()
        notifications_data = []
        
        for note in notifications:
            notifications_data.append({
                'id': note[0],
                'title': note[1],
                'message': note[2],
                'type': note[3],
                'is_read': note[4],
                'created_at': note[5].strftime('%Y-%m-%d %H:%M') if note[5] else ''
            })
        
        cursor.close()
        conn.close()
        
        # Count unread notifications
        unread_count = sum(1 for n in notifications_data if not n['is_read'])
        
        return jsonify({
            'success': True,
            'notifications': notifications_data,
            'unread_count': unread_count
        })
    
    except Exception as e:
        print(f"Notifications API error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close() 
# ----------- End of Driver Routes -----------
# ----------- Admin Routes -----------        
# ----------- Admin Required Decorators -----------
def admin_login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_id' not in session or not session.get('authenticated'):
            flash('Please login to access this page', 'error')
            return redirect(url_for('admin_login'))
        
        if not validate_session():
            session.clear()
            flash('Session expired or invalid. Please login again.', 'error')
            return redirect(url_for('admin_login'))
        
        # IP whitelist check (optional)
        if SECURITY_CONFIG.get('IP_WHITELIST'):
            if request.remote_addr not in SECURITY_CONFIG['IP_WHITELIST']:
                try:
                    conn = get_db_connection()
                    if conn:
                        cursor = conn.cursor()
                        cursor.execute("""
                            INSERT INTO security_logs (admin_id, event_type, ip_address, user_agent, details)
                            VALUES (%s, 'unauthorized_ip', %s, %s, %s)
                        """, (session['admin_id'], request.remote_addr,
                              request.user_agent.string, 'Access from non-whitelisted IP'))
                        conn.commit()
                        cursor.close()
                        conn.close()
                except Exception:
                    pass
                flash('Access denied from this IP address', 'error')
                return redirect(url_for('admin_login'))

        refresh_session()
        return f(*args, **kwargs)
    return decorated_function


def super_admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_id' not in session:
            flash('Please login to access this page', 'error')
            return redirect(url_for('admin_login'))
        if session.get('admin_role') != 'super_admin':
            flash('Access denied. Super admin privileges required.', 'error')
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function

# ----------- Admin Routes -----------

@app.route('/admin_index')
def admin_index():
    return render_template('/admin/admin_index.html')

@app.route('/admin_login', methods=['GET', 'POST'])
def admin_login():
    """Admin login page with enhanced security."""
    if 'admin_id' in session and validate_session():
        return redirect(url_for('admin_dashboard'))

    if request.method == 'GET':
        csrf_token = generate_csrf_token()
        csp_nonce = secrets.token_hex(16)
        session['csp_nonce'] = csp_nonce
        session['csrf_token'] = csrf_token
        return render_template('admin/admin_login.html',
                               csrf_token=csrf_token,
                               csp_nonce=csp_nonce)

    # POST request - handle login
    if request.method == 'POST':
        try:
            # FIX 5: Parse data first (JSON or form) before reading any fields
            data = request.get_json(silent=True) or request.form

            # FIX 6: Read csrfToken from the parsed data body (frontend sends it in JSON body)
              # Verify CSRF token
            csrf_token = request.headers.get('X-CSRF-Token')
            if not verify_csrf_token(csrf_token):
                return jsonify({
                'success': False,
                'message': 'Security token validation failed'
            }), 403


            username = (data.get('username') or '').strip().lower()
            password = data.get('password') or ''
            print("Entered password:", password)
            # password_hash = generate_password_hash(password)



            # FIX 7: Properly coerce remember_me to boolean for both JSON (bool) and form (string)
            raw_remember = data.get('remember_me', False)
            if isinstance(raw_remember, bool):
                remember_me = raw_remember
            else:
                remember_me = str(raw_remember).lower() == 'true'

            if not username or not password:
                return jsonify({'success': False, 'message': 'Username and password required'}), 400

            # Check rate limiting
            if not check_rate_limit(request.remote_addr, 'login'):
                return jsonify({'success': False, 'message': 'Rate limit exceeded. Try again later.'}), 429

            # Check login attempts
            can_login, message = check_login_attempts(username, request.remote_addr)
            if not can_login:
                return jsonify({'success': False, 'message': message}), 429

            conn = get_db_connection()
            if not conn:
                return jsonify({'success': False, 'message': 'Database connection error'}), 500

            cursor = conn.cursor()
            cursor.execute("""
                SELECT admin_id, username, password_hash, full_name, email, role, is_active,
                       two_factor_enabled, last_login, force_password_change,
                       account_locked_until, failed_attempts
                FROM admin_users
                WHERE (LOWER(username) = %s OR LOWER(email) = %s) AND is_active = TRUE
            """, (username, username))

            admin = cursor.fetchone()
           
            print("DB Admin Record:", admin)


            if not admin:
                cursor.close()
                conn.close()
                log_failed_attempt(username, request.remote_addr, request.user_agent.string)
                return jsonify({'success': False, 'message': 'Invalid credentials'}), 401

            (admin_id, db_username, password_hash, full_name, email, role, is_active,
             two_factor_enabled, last_login, force_password_change,
             account_locked_until, failed_attempts) = admin
            print("Stored hash:", password_hash)
            print("Password check result:", check_password(password, password_hash))

            # Check if account is locked
            if account_locked_until and account_locked_until > datetime.now():
                cursor.close()
                conn.close()
                return jsonify({
                    'success': False,
                    'message': f'Account locked until {account_locked_until.strftime("%Y-%m-%d %H:%M:%S")}'
                }), 423

            # Verify password
            if not check_password(password, password_hash):
                cursor.execute("""
                    UPDATE admin_users
                    SET failed_attempts = failed_attempts + 1,
                        last_failed_attempt = %s
                    WHERE admin_id = %s
                """, (datetime.now(), admin_id))
                if failed_attempts + 1 >= SECURITY_CONFIG['MAX_LOGIN_ATTEMPTS']:
                    lock_until = datetime.now() + timedelta(seconds=SECURITY_CONFIG['LOCKOUT_TIME'])
                    cursor.execute("""
                        UPDATE admin_users
                        SET account_locked_until = %s
                        WHERE admin_id = %s
                    """, (lock_until, admin_id))
                conn.commit()
                cursor.close()
                conn.close()
                log_failed_attempt(username, request.remote_addr, request.user_agent.string)
                return jsonify({'success': False, 'message': 'Invalid credentials'}), 401

            # Reset failed attempts on successful password verification
            cursor.execute("""
                UPDATE admin_users
                SET failed_attempts = 0, account_locked_until = NULL,
                    last_login = %s, login_count = login_count + 1
                WHERE admin_id = %s
            """, (datetime.now(), admin_id))

            # Check if password change is forced
            if force_password_change:
                session['admin_temp_id'] = admin_id
                session['force_password_change'] = True
                conn.commit()
                cursor.close()
                conn.close()
                return jsonify({
                    'success': True,
                    'requires_password_change': True,
                    'message': 'Password change required'
                })

            # Handle 2FA if enabled
            if two_factor_enabled:
                session['admin_temp_id'] = admin_id
                session['2fa_required'] = True

                code = generate_2fa_token()
                expiry = datetime.now() + timedelta(seconds=SECURITY_CONFIG['2FA_EXPIRY'])

                # Store code in DB only — not in session
                cursor.execute("""
                    INSERT INTO two_factor_attempts (admin_id, code, sent_to, expires_at)
                    VALUES (%s, %s, %s, %s)
                """, (admin_id, code, email, expiry))

                # TODO: Replace print with real email/SMS delivery
                print(f"2FA Code for {email}: {code}")

                conn.commit()
                cursor.close()
                conn.close()

                return jsonify({
                    'success': True,
                    'requires_2fa': True,
                    'message': '2FA code sent to registered email'
                })

            # No 2FA — establish full session
            session['admin_id'] = admin_id
            session['admin_username'] = db_username
            session['admin_name'] = full_name
            session['admin_email'] = email
            session['admin_role'] = role
            session['session_start'] = time.time()
            session['fingerprint'] = generate_session_fingerprint()
            session['authenticated'] = True

            # FIX 8: Set session lifetime correctly
            session.permanent = True
            if remember_me:
                app.permanent_session_lifetime = timedelta(days=SECURITY_CONFIG['REMEMBER_ME_DAYS'])
            else:
                app.permanent_session_lifetime = timedelta(seconds=SECURITY_CONFIG['SESSION_TIMEOUT'])

            # Log successful login
            cursor.execute("""
                INSERT INTO admin_activity_logs (admin_id, activity_type, ip_address, user_agent, details)
                VALUES (%s, 'login_success', %s, %s, %s)
            """, (admin_id, request.remote_addr, request.user_agent.string,
                  f"Browser: {request.user_agent.browser}, Platform: {request.user_agent.platform}"))

            conn.commit()
            cursor.close()
            conn.close()

            # FIX 9: Invalidate old CSRF token after successful login (token rotation)
            session.pop('csrf_token', None)

            return jsonify({
                'success': True,
                'message': 'Login successful',
                'redirect': url_for('admin_dashboard')
            })

        except Exception as e:
            print(f"Admin login error: {e}")
            return jsonify({'success': False, 'message': 'Login failed. Please try again.'}), 500
        
@app.route('/admin/verify-2fa', methods=['GET', 'POST'])
def two_factor():
    """2FA verification page"""
    if 'admin_temp_id' not in session or not session.get('2fa_required'):
        flash('2FA session expired. Please login again.', 'error')
        return redirect(url_for('admin_login'))
    
    if request.method == 'GET':
        csrf_token = generate_csrf_token()
        nonce = secrets.token_hex(16)
        return render_template('admin/admin_2fa.html', csrf_token=csrf_token, nonce=nonce)
    
    # POST - verify code
    try:
        data = request.get_json()
        code = data.get('code', '').strip()
        csrf_token = request.headers.get('X-CSRF-Token') or data.get('csrfToken')
        if not verify_csrf_token(csrf_token):
            return jsonify({'success': False, 'message': 'CSRF validation failed'}), 403    
        
        # Rate limiting
        if not check_rate_limit(request.remote_addr, '2fa'):
            return jsonify({'success': False, 'message': 'Too many attempts. Try again later.'}), 429
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Verify code from database
        cursor.execute("""
            SELECT attempt_id, expires_at, used
            FROM two_factor_attempts
            WHERE admin_id = %s AND code = %s AND expires_at > %s AND used = FALSE
            ORDER BY created_at DESC LIMIT 1
        """, (session['admin_temp_id'], code, datetime.now()))
        
        attempt = cursor.fetchone()
        
        if not attempt:
            # Log failed attempt
            cursor.execute("""
                INSERT INTO security_logs (admin_id, event_type, ip_address, user_agent, details)
                VALUES (%s, '2fa_failed', %s, %s, %s)
            """, (session['admin_temp_id'], request.remote_addr, request.user_agent.string, f"Failed 2FA attempt with code: {code}"))
            conn.commit()
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid or expired code'}), 400
        
        attempt_id, expires_at, used = attempt
        
        # Mark code as used
        cursor.execute("""
            UPDATE two_factor_attempts SET used = TRUE, used_at = %s
            WHERE attempt_id = %s
        """, (datetime.now(), attempt_id))
        
        # Get admin details
        admin_id = session['admin_temp_id']
        cursor.execute("""
            SELECT admin_id, username, full_name, email, role
            FROM admin_users WHERE admin_id = %s
        """, (admin_id,))
        admin = cursor.fetchone()
        if not admin:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Admin not found'}), 404
        
        admin_id, username, full_name, email, role = admin
        
        # Set full session
        # Set full session
        session['admin_id'] = admin_id
        session['admin_username'] = username
        session['admin_name'] = full_name
        session['admin_email'] = email
        session['admin_role'] = role
        session['session_start'] = time.time()
        session['fingerprint'] = generate_session_fingerprint()
        session['authenticated'] = True
        
        # Clear temp
        session.pop('admin_temp_id', None)
        session.pop('2fa_required', None)
        session.pop('2fa_code', None)
        session.pop('2fa_expires', None)
        
        # Update last login
        cursor.execute("""
            UPDATE admin_users 
            SET last_login = %s, login_count = login_count + 1 
            WHERE admin_id = %s
        """, (datetime.now(), admin_id))
        
        # Log successful 2FA
        cursor.execute("""
            INSERT INTO admin_activity_logs (admin_id, activity_type, ip_address, user_agent, details)
            VALUES (%s, '2fa_success', %s, %s, %s)
        """, (admin_id, request.remote_addr, request.user_agent.string, '2FA verification successful'))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': '2FA verification successful',
            'redirect': url_for('admin_dashboard')
        })
        
    except Exception as e:
        print(f"2FA verification error: {e}")
        return jsonify({'success': False, 'message': 'Verification failed'}), 500

@app.route('/resend-2fa', methods=['POST'])
def resend_2fa():
    """Resend 2FA code"""
    if 'admin_temp_id' not in session or not session.get('2fa_required'):
        return jsonify({'success': False, 'message': 'Session expired'}), 400
    
    try:
        admin_id = session['admin_temp_id']
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Get admin email
        cursor.execute("SELECT email FROM admin_users WHERE admin_id = %s", (admin_id,))
        admin = cursor.fetchone()
        if not admin:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Admin not found'}), 404
        
        email = admin[0]
        
        # Generate new code
        code = generate_2fa_token()
        session['2fa_code'] = code
        session['2fa_expires'] = datetime.now() + timedelta(seconds=SECURITY_CONFIG['2FA_EXPIRY'])
        
        # Store in database
        cursor.execute("""
            INSERT INTO two_factor_attempts (admin_id, code, sent_to, expires_at)
            VALUES (%s, %s, %s, %s)
        """, (admin_id, code, email, datetime.now() + timedelta(seconds=SECURITY_CONFIG['2FA_EXPIRY'])))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        # TODO: Send actual email/SMS
        print(f"New 2FA Code for {email}: {code}")
        
        return jsonify({'success': True, 'message': 'New code sent'})
        
    except Exception as e:
        print(f"Resend 2FA error: {e}")
        return jsonify({'success': False, 'message': 'Failed to resend code'}), 500

@app.route('/admin_forgot_password', methods=['GET', 'POST'])
def admin_forgot_password():
    """Admin forgot password page with enhanced security"""
    if request.method == 'GET':
        csrf_token = generate_csrf_token()
        session['csrf_token'] = csrf_token
        nonce = secrets.token_hex(16)
        return render_template('admin/admin_forgot_password.html', csrf_token=csrf_token, nonce=nonce)
    
    # POST request - handle forgot password
    try:
        # Verify CSRF token
        csrf_token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
        if not verify_csrf_token(csrf_token):
            return jsonify({'success': False, 'message': 'Security token validation failed'}), 403
        
        data = request.get_json() if request.is_json else request.form
        email = data.get('email', '').strip().lower()
        
        if not email:
            return jsonify({'success': False, 'message': 'Email required'}), 400
        
        conn = get_db_connection()
        if not conn:
            return jsonify({'success': False, 'message': 'Database connection error'}), 500
        
        cursor = conn.cursor()
        cursor.execute("""
            SELECT admin_id, full_name FROM admin_users 
            WHERE LOWER(email) = %s AND is_active = TRUE
        """, (email,))
        
        admin = cursor.fetchone()
        
        if not admin:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'If the email exists, a reset link will be sent'}), 200
        
        admin_id, full_name = admin
        
        # Generate password reset token
        reset_token = secrets.token_urlsafe(48)
        expires_at = datetime.now() + timedelta(hours=1)
        
        cursor.execute("""
            INSERT INTO password_reset_tokens (user_id, user_type, token, expires_at)
            VALUES (%s, 'admin', %s, %s)
        """, (admin_id, reset_token, expires_at))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        # Send password reset email (placeholder function)
        # send_password_reset_email(email, full_name, reset_token)
        print(f"Password reset link for {email}: {url_for('reset_password', token=reset_token, _external=True)}")
        
        return jsonify({'success': True, 'message': 'If the email exists, a reset link will be sent'})
    except Exception as e:
        print(f"Forgot password error:\n{e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/admin_change_password', methods=['GET', 'POST'])
def admin_change_password():
    """Handle forced password change"""
    if 'admin_temp_id' not in session or not session.get('force_password_change'):
        flash('Invalid session', 'error')
        return redirect(url_for('admin_login'))

    if request.method == 'GET':
        csrf_token = generate_csrf_token()
        session['csrf_token'] = csrf_token
        nonce = secrets.token_hex(16)
        return render_template('admin/change_password.html', csrf_token=csrf_token, nonce=nonce)

    # POST request – process password change
    try:
        data = request.get_json()
        current_password = data.get('current_password', '')
        new_password = data.get('new_password', '')
        confirm_password = data.get('confirm_password', '')

        # Validate input
        if not current_password or not new_password or not confirm_password:
            return jsonify({'success': False, 'message': 'All fields are required'}), 400
        if new_password != confirm_password:
            return jsonify({'success': False, 'message': 'Passwords do not match'}), 400

        # Check complexity
        is_valid, msg = check_password_complexity(new_password)
        if not is_valid:
            return jsonify({'success': False, 'message': msg}), 400

        admin_id = session['admin_temp_id']
        conn = get_db_connection()
        cursor = conn.cursor()

        # Verify current password
        cursor.execute("SELECT password_hash FROM admin_users WHERE admin_id = %s", (admin_id,))
        admin = cursor.fetchone()
        if not admin or not check_password(admin[0], current_password):
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Current password is incorrect'}), 400

        # Update password
        new_hash = hash_password(new_password)
        cursor.execute("""
            UPDATE admin_users 
            SET password_hash = %s, force_password_change = FALSE,
                password_changed_at = %s, updated_at = %s
            WHERE admin_id = %s
        """, (new_hash, datetime.now(), datetime.now(), admin_id))

        # Get admin details to create full session
        cursor.execute("SELECT admin_id, username, full_name, email, role FROM admin_users WHERE admin_id = %s", (admin_id,))
        admin_details = cursor.fetchone()
        session['admin_id'] = admin_details[0]
        session['admin_username'] = admin_details[1]
        session['admin_name'] = admin_details[2]
        session['admin_email'] = admin_details[3]
        session['admin_role'] = admin_details[4]
        session['session_start'] = time.time()
        session['fingerprint'] = generate_session_fingerprint()

        # Clear temp
        session.pop('admin_temp_id', None)
        session.pop('force_password_change', None)

        # Log
        cursor.execute("""
            INSERT INTO admin_activity_logs (admin_id, activity_type, ip_address, user_agent, details)
            VALUES (%s, 'password_change', %s, %s, %s)
        """, (admin_id, request.remote_addr, request.user_agent.string, 'Forced password change completed'))

        conn.commit()
        cursor.close()
        conn.close()

        return jsonify({'success': True, 'message': 'Password changed successfully', 'redirect': url_for('admin_index')})

    except Exception as e:
        print(f"Password change error: {e}")
        return jsonify({'success': False, 'message': 'Failed to change password'}), 500

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Admin forgot password (alternative route using the same table)"""
    if request.method == 'GET':
        csrf_token = generate_csrf_token()
        nonce = secrets.token_hex(16)
        return render_template('admin/forgot_password.html', csrf_token=csrf_token, nonce=nonce)
    
    # POST request
    try:
        data = request.get_json()
        email = data.get('email', '').strip().lower()
        if not email:
            return jsonify({'success': False, 'message': 'Email required'}), 400

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT admin_id, full_name FROM admin_users 
            WHERE email = %s AND is_active = TRUE
        """, (email,))
        admin = cursor.fetchone()
        if not admin:
            cursor.close()
            conn.close()
            # Do not reveal whether the email exists
            return jsonify({'success': True, 'message': 'If the email exists, you will receive a reset link'})

        admin_id, full_name = admin
        reset_token = secrets.token_urlsafe(32)
        expires_at = datetime.now() + timedelta(hours=1)

        cursor.execute("""
            INSERT INTO password_reset_tokens (user_id, user_type, token, expires_at)
            VALUES (%s, 'admin', %s, %s)
            ON CONFLICT (user_id, user_type) 
            DO UPDATE SET token = %s, expires_at = %s, created_at = %s
        """, (admin_id, reset_token, expires_at, reset_token, expires_at, datetime.now()))

        reset_link = url_for('reset_password', token=reset_token, _external=True)
        # TODO: Send email with reset_link
        print(f"Password reset link for {email}: {reset_link}")

        conn.commit()
        cursor.close()
        conn.close()
        return jsonify({'success': True, 'message': 'Password reset link sent to your email'})

    except Exception as e:
        print(f"Forgot password error: {e}")
        return jsonify({'success': False, 'message': 'Failed to process request'}), 500

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    if request.method == 'GET':
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT user_id FROM password_reset_tokens 
            WHERE token = %s AND user_type = 'admin' AND expires_at > %s
        """, (token, datetime.now()))
        valid = cursor.fetchone()
        cursor.close()
        conn.close()
        if not valid:
            flash('Invalid or expired reset link', 'error')
            return redirect(url_for('admin_login'))
        csrf_token = generate_csrf_token()
        nonce = secrets.token_hex(16)
        return render_template('admin/reset_password.html', token=token, csrf_token=csrf_token, nonce=nonce)
    
    # POST
    try:
        # Verify CSRF token
        csrf_token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
        if not verify_csrf_token(csrf_token):
            return jsonify({'success': False, 'message': 'CSRF validation failed'}), 403

        data = request.get_json()
        token = data.get('token', '')
        password = data.get('password', '')
        confirm = data.get('confirm_password', '')
        if not token or not password or not confirm:
            return jsonify({'success': False, 'message': 'All fields required'}), 400
        if password != confirm:
            return jsonify({'success': False, 'message': 'Passwords do not match'}), 400
        if len(password) < SECURITY_CONFIG['PASSWORD_MIN_LENGTH']:
            return jsonify({'success': False, 'message': f'Password must be at least {SECURITY_CONFIG["PASSWORD_MIN_LENGTH"]} characters'}), 400
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT user_id FROM password_reset_tokens 
            WHERE token = %s AND user_type = 'admin' AND expires_at > %s
        """, (token, datetime.now()))
        valid = cursor.fetchone()
        if not valid:
            cursor.close()
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid or expired token'}), 400
        
        admin_id = valid[0]
        password_hash = hash_password(password)
        cursor.execute("""
            UPDATE admin_users SET password_hash = %s, updated_at = %s
            WHERE admin_id = %s
        """, (password_hash, datetime.now(), admin_id))
        cursor.execute("DELETE FROM password_reset_tokens WHERE token = %s", (token,))
        cursor.execute("""
            INSERT INTO admin_activity_logs (admin_id, activity_type, ip_address, user_agent)
            VALUES (%s, 'password_reset', %s, %s)
        """, (admin_id, request.remote_addr, request.user_agent.string))
        conn.commit()
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Password reset successful', 'redirect': url_for('admin_login')})
    except Exception as e:
        print(f"Reset password error: {e}")
        return jsonify({'success': False, 'message': 'Failed to reset password'}), 500

@app.route('/logout')
def logout():
    if 'admin_id' in session:
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO admin_activity_logs (admin_id, activity_type, ip_address, user_agent)
                VALUES (%s, 'logout', %s, %s)
            """, (session['admin_id'], request.remote_addr, request.user_agent.string))
            conn.commit()
            cursor.close()
            conn.close()
        except:
            pass
    session.clear()
    flash('Logged out successfully', 'success')
    return redirect(url_for('admin_login'))

# ----------- Admin Dashboard Routes -----------
@app.route('/admin/dashboard')
@admin_login_required
def admin_dashboard():
    """Admin dashboard"""
    # print("SESSION:", dict(session))
    print("Admin Dashboard accessed by admin_id:", session.get('admin_id'))
    print("Admin Dashboard accessed by admin_name:", session.get('admin_name'))

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Get dashboard stats
        stats = {}
        
        # Total customers
        cursor.execute("SELECT COUNT(*) FROM customers WHERE is_active = TRUE")
        stats['total_customers'] = cursor.fetchone()[0] or 0
        
        # Total drivers
        cursor.execute("SELECT COUNT(*) FROM drivers WHERE is_approved = TRUE")
        stats['total_drivers'] = cursor.fetchone()[0] or 0
        
        # Active drivers (online in last 24 hours)
        cursor.execute("""
            SELECT COUNT(*) FROM drivers 
            WHERE is_online = TRUE AND last_active >= NOW() - INTERVAL '24 hours'
        """)
        stats['active_drivers'] = cursor.fetchone()[0] or 0
        
        # Total orders
        cursor.execute("SELECT COUNT(*) FROM orders")
        stats['total_orders'] = cursor.fetchone()[0] or 0
        
        # Today's orders
        cursor.execute("SELECT COUNT(*) FROM orders WHERE DATE(created_at) = CURRENT_DATE")
        stats['today_orders'] = cursor.fetchone()[0] or 0
        
        # Pending driver approvals
        cursor.execute("SELECT COUNT(*) FROM approval_queue WHERE status = 'pending'")
        stats['pending_approvals'] = cursor.fetchone()[0] or 0
        
        # Total revenue
        cursor.execute("SELECT COALESCE(SUM(total_amount), 0) FROM orders WHERE status = 'completed'")
        stats['total_revenue'] = float(cursor.fetchone()[0] or 0)
        
        # Today's revenue
        cursor.execute("""
            SELECT COALESCE(SUM(total_amount), 0) 
            FROM orders 
            WHERE status = 'completed' AND DATE(created_at) = CURRENT_DATE
        """)
        stats['today_revenue'] = float(cursor.fetchone()[0] or 0)
        
        # Get recent orders
        cursor.execute("""
            SELECT o.order_id, o.customer_id, c.first_name || ' ' || c.last_name as customer_name,
                   o.total_amount, o.status, o.created_at,
                   d.first_name || ' ' || d.last_name as driver_name
            FROM orders o
            LEFT JOIN customers c ON o.customer_id = c.customer_id
            LEFT JOIN drivers d ON o.driver_id = d.driver_id
            ORDER BY o.created_at DESC
            LIMIT 10
        """)
        recent_orders = cursor.fetchall()
        
        # Get recent customers
        cursor.execute("""
            SELECT customer_id, first_name, last_name, email, phone, created_at
            FROM customers
            WHERE is_active = TRUE
            ORDER BY created_at DESC
            LIMIT 10
        """)
        recent_customers = cursor.fetchall()
        
        # Get recent drivers
        cursor.execute("""
            SELECT driver_id, first_name, last_name, email, phone, created_at, is_online
            FROM drivers
            WHERE is_approved = TRUE
            ORDER BY created_at DESC
            LIMIT 10
        """)
        recent_drivers = cursor.fetchall()
        
        # Get admin notifications
        cursor.execute("""
            SELECT notification_id, title, message, created_at, is_read
            FROM admin_notifications
            WHERE admin_id = %s
            ORDER BY created_at DESC
            LIMIT 10
        """, (session['admin_id'],))
        notifications = cursor.fetchall()
        
        # Get system alerts (e.g., low stock, pending approvals)
        alerts = []
        if stats['pending_approvals'] > 0:
            alerts.append({
                'type': 'warning',
                'message': f'{stats["pending_approvals"]} drivers pending approval',
                'link': url_for('driver_approvals')
            })
        
        # Get revenue chart data (last 7 days)
        cursor.execute("""
            SELECT DATE(created_at) as date, 
                   COUNT(*) as order_count,
                   COALESCE(SUM(total_amount), 0) as revenue
            FROM orders
            WHERE created_at >= CURRENT_DATE - INTERVAL '7 days'
            GROUP BY DATE(created_at)
            ORDER BY date
        """)
        revenue_data = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        return render_template('admin/admin_dashboard.html',
                             stats=stats,
                             recent_orders=recent_orders,
                             recent_customers=recent_customers,
                             recent_drivers=recent_drivers,
                             notifications=notifications,
                             alerts=alerts,
                             revenue_data=revenue_data)
        
    except Exception as e:
        print(f"Dashboard error: {e}")
        flash('Error loading dashboard', 'error')
        return render_template('admin/admin_dashboard.html')
# ----------- Driver Management Routes -----------
@app.route('/admin/driver-approvals')
@admin_login_required
def driver_approvals():
    """Driver approval management"""
    return render_template('admin/driver_approvals.html')

@app.route('/admin/drivers')
@admin_login_required
def manage_drivers():
    """Manage all drivers"""
    return render_template('admin/manage_drivers.html')

@app.route('/api/admin/drivers', methods=['GET'])
@admin_login_required
def api_get_drivers():
    """Get drivers with filtering and pagination"""
    try:
        # Get query parameters
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 20))
        status = request.args.get('status', 'all')
        search = request.args.get('search', '').strip()
        
        offset = (page - 1) * per_page
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Build query
        query = """
            SELECT d.driver_id, d.first_name, d.last_name, d.email, d.phone, 
                   d.created_at, d.is_approved, d.is_online, d.vehicle_make, 
                   d.vehicle_model, d.license_plate, d.rating,
                   COUNT(o.order_id) as total_orders,
                   COALESCE(SUM(o.total_amount), 0) as total_earnings
            FROM drivers d
            LEFT JOIN orders o ON d.driver_id = o.driver_id
            WHERE 1=1
        """
        params = []
        
        # Apply filters
        if status != 'all':
            if status == 'approved':
                query += " AND d.is_approved = TRUE"
            elif status == 'pending':
                query += " AND d.is_approved = FALSE"
            elif status == 'online':
                query += " AND d.is_online = TRUE"
            elif status == 'offline':
                query += " AND d.is_online = FALSE"
        
        if search:
            query += """
                AND (d.first_name ILIKE %s OR d.last_name ILIKE %s 
                     OR d.email ILIKE %s OR d.phone ILIKE %s 
                     OR d.license_plate ILIKE %s)
            """
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term, search_term, search_term])
        
        # Add grouping and ordering
        query += " GROUP BY d.driver_id ORDER BY d.created_at DESC"
        
        # Get total count
        count_query = f"SELECT COUNT(*) FROM ({query}) as subquery"
        cursor.execute(count_query, params)
        total_count = cursor.fetchone()[0] or 0
        
        # Add pagination
        query += " LIMIT %s OFFSET %s"
        params.extend([per_page, offset])
        
        cursor.execute(query, params)
        drivers = cursor.fetchall()
        
        # Format response
        driver_data = []
        for driver in drivers:
            driver_data.append({
                'id': driver[0],
                'first_name': driver[1],
                'last_name': driver[2],
                'email': driver[3],
                'phone': driver[4],
                'created_at': driver[5].strftime('%Y-%m-%d %H:%M') if driver[5] else '',
                'is_approved': driver[6],
                'is_online': driver[7],
                'vehicle_make': driver[8],
                'vehicle_model': driver[9],
                'license_plate': driver[10],
                'rating': float(driver[11] or 0),
                'total_orders': driver[12] or 0,
                'total_earnings': float(driver[13] or 0)
            })
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'drivers': driver_data,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total_count,
                'total_pages': (total_count + per_page - 1) // per_page
            }
        })
        
    except Exception as e:
        print(f"Get drivers error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/admin/driver/<int:driver_id>', methods=['GET', 'PUT', 'DELETE'])
@admin_login_required
def api_driver_detail(driver_id):
    """Get, update, or delete driver"""
    if request.method == 'GET':
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # Get driver details
            cursor.execute("""
                SELECT d.*, 
                       COUNT(o.order_id) as total_orders,
                       COALESCE(SUM(o.total_amount), 0) as total_earnings,
                       COALESCE(AVG(o.rating), 0) as avg_rating
                FROM drivers d
                LEFT JOIN orders o ON d.driver_id = o.driver_id AND o.status = 'completed'
                WHERE d.driver_id = %s
                GROUP BY d.driver_id
            """, (driver_id,))
            
            driver = cursor.fetchone()
            if not driver:
                cursor.close()
                conn.close()
                return jsonify({'success': False, 'message': 'Driver not found'}), 404
            
            # Get column names
            colnames = [desc[0] for desc in cursor.description]
            driver_dict = dict(zip(colnames, driver))
            
            # Get documents
            cursor.execute("""
                SELECT document_type, file_url, file_name, is_verified, uploaded_at
                FROM driver_documents
                WHERE driver_id = %s
            """, (driver_id,))
            
            documents = cursor.fetchall()
            documents_data = []
            for doc in documents:
                documents_data.append({
                    'type': doc[0],
                    'file_url': doc[1],
                    'file_name': doc[2],
                    'is_verified': doc[3],
                    'uploaded_at': doc[4].strftime('%Y-%m-%d %H:%M') if doc[4] else ''
                })
            
            # Get recent orders
            cursor.execute("""
                SELECT order_id, customer_id, total_amount, status, created_at
                FROM orders
                WHERE driver_id = %s
                ORDER BY created_at DESC
                LIMIT 10
            """, (driver_id,))
            
            recent_orders = cursor.fetchall()
            orders_data = []
            for order in recent_orders:
                orders_data.append({
                    'id': order[0],
                    'customer_id': order[1],
                    'total_amount': float(order[2] or 0),
                    'status': order[3],
                    'created_at': order[4].strftime('%Y-%m-%d %H:%M') if order[4] else ''
                })
            
            cursor.close()
            conn.close()
            
            # Format response
            response = {
                'driver': {
                    'id': driver_dict['driver_id'],
                    'first_name': driver_dict['first_name'],
                    'last_name': driver_dict['last_name'],
                    'email': driver_dict['email'],
                    'phone': driver_dict['phone'],
                    'id_number': driver_dict['id_number'],
                    'dob': driver_dict['dob'].strftime('%Y-%m-%d') if driver_dict['dob'] else '',
                    'address': driver_dict['address'],
                    'city': driver_dict['city'],
                    'vehicle_make': driver_dict['vehicle_make'],
                    'vehicle_model': driver_dict['vehicle_model'],
                    'vehicle_year': driver_dict['vehicle_year'],
                    'license_plate': driver_dict['license_plate'],
                    'license_number': driver_dict['license_number'],
                    'license_expiry': driver_dict['license_expiry'].strftime('%Y-%m-%d') if driver_dict['license_expiry'] else '',
                    'prdp_number': driver_dict['prdp_number'],
                    'prdp_expiry': driver_dict['prdp_expiry'].strftime('%Y-%m-%d') if driver_dict['prdp_expiry'] else '',
                    'is_approved': driver_dict['is_approved'],
                    'is_online': driver_dict['is_online'],
                    'rating': float(driver_dict['avg_rating'] or 0),
                    'total_orders': driver_dict['total_orders'] or 0,
                    'total_earnings': float(driver_dict['total_earnings'] or 0),
                    'created_at': driver_dict['created_at'].strftime('%Y-%m-%d %H:%M') if driver_dict['created_at'] else '',
                    'last_active': driver_dict['last_active'].strftime('%Y-%m-%d %H:%M') if driver_dict['last_active'] else ''
                },
                'documents': documents_data,
                'recent_orders': orders_data
            }
            
            return jsonify({'success': True, 'data': response})
            
        except Exception as e:
            print(f"Get driver detail error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500
    
    elif request.method == 'PUT':
        try:
            data = request.get_json()
            
            # Validate required fields
            if not data:
                return jsonify({'success': False, 'message': 'No data provided'}), 400
            
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # Check if driver exists
            cursor.execute("SELECT driver_id FROM drivers WHERE driver_id = %s", (driver_id,))
            if not cursor.fetchone():
                cursor.close()
                conn.close()
                return jsonify({'success': False, 'message': 'Driver not found'}), 404
            
            # Build update query
            update_fields = []
            update_values = []
            
            allowed_fields = ['first_name', 'last_name', 'phone', 'address', 'city',
                            'vehicle_make', 'vehicle_model', 'vehicle_year', 'license_plate',
                            'license_number', 'license_expiry', 'prdp_number', 'prdp_expiry',
                            'is_approved', 'is_active']
            
            for field in allowed_fields:
                if field in data:
                    update_fields.append(f"{field} = %s")
                    update_values.append(data[field])
            
            if not update_fields:
                cursor.close()
                conn.close()
                return jsonify({'success': False, 'message': 'No valid fields to update'}), 400
            
            update_values.append(datetime.now())  # updated_at
            update_values.append(driver_id)  # WHERE condition
            
            update_query = f"""
                UPDATE drivers 
                SET {', '.join(update_fields)}, updated_at = %s
                WHERE driver_id = %s
            """
            
            cursor.execute(update_query, update_values)
            
            # Log activity
            cursor.execute("""
                INSERT INTO admin_activity_logs (admin_id, activity_type, details, ip_address)
                VALUES (%s, 'update_driver', %s, %s)
            """, (session['admin_id'], 
                  f"Updated driver {driver_id}: {', '.join(update_fields)}",
                  request.remote_addr))
            
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({'success': True, 'message': 'Driver updated successfully'})
            
        except Exception as e:
            print(f"Update driver error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500
    
    elif request.method == 'DELETE':
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # Check if driver exists
            cursor.execute("SELECT first_name, last_name FROM drivers WHERE driver_id = %s", (driver_id,))
            driver = cursor.fetchone()
            if not driver:
                cursor.close()
                conn.close()
                return jsonify({'success': False, 'message': 'Driver not found'}), 404
            
            # Soft delete (deactivate) instead of hard delete
            cursor.execute("""
                UPDATE drivers 
                SET is_active = FALSE, deactivated_at = %s, deactivated_by = %s
                WHERE driver_id = %s
            """, (datetime.now(), session['admin_id'], driver_id))
            
            # Log activity
            cursor.execute("""
                INSERT INTO admin_activity_logs (admin_id, activity_type, details, ip_address)
                VALUES (%s, 'deactivate_driver', %s, %s)
            """, (session['admin_id'], 
                  f"Deactivated driver {driver_id}: {driver[0]} {driver[1]}",
                  request.remote_addr))
            
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({'success': True, 'message': 'Driver deactivated successfully'})
            
        except Exception as e:
            print(f"Delete driver error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Customer Management Routes -----------
@app.route('/admin/customers')
@admin_login_required
def manage_customers():
    """Manage all customers"""
    return render_template('admin/manage_customers.html')

@app.route('/api/admin/customers', methods=['GET'])
@admin_login_required
def api_get_customers():
    """Get customers with filtering and pagination"""
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 20))
        status = request.args.get('status', 'active')
        search = request.args.get('search', '').strip()
        
        offset = (page - 1) * per_page
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Build query
        query = """
            SELECT c.customer_id, c.first_name, c.last_name, c.email, c.phone, 
                   c.created_at, c.is_active, c.subscription_type,
                   COUNT(o.order_id) as total_orders,
                   COALESCE(SUM(o.total_amount), 0) as total_spent
            FROM customers c
            LEFT JOIN orders o ON c.customer_id = o.customer_id
            WHERE 1=1
        """
        params = []
        
        # Apply filters
        if status == 'active':
            query += " AND c.is_active = TRUE"
        elif status == 'inactive':
            query += " AND c.is_active = FALSE"
        
        if search:
            query += """
                AND (c.first_name ILIKE %s OR c.last_name ILIKE %s 
                     OR c.email ILIKE %s OR c.phone ILIKE %s)
            """
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term, search_term])
        
        # Add grouping and ordering
        query += " GROUP BY c.customer_id ORDER BY c.created_at DESC"
        
        # Get total count
        count_query = f"SELECT COUNT(*) FROM ({query}) as subquery"
        cursor.execute(count_query, params)
        total_count = cursor.fetchone()[0] or 0
        
        # Add pagination
        query += " LIMIT %s OFFSET %s"
        params.extend([per_page, offset])
        
        cursor.execute(query, params)
        customers = cursor.fetchall()
        
        # Format response
        customer_data = []
        for customer in customers:
            customer_data.append({
                'id': customer[0],
                'first_name': customer[1],
                'last_name': customer[2],
                'email': customer[3],
                'phone': customer[4],
                'created_at': customer[5].strftime('%Y-%m-%d %H:%M') if customer[5] else '',
                'is_active': customer[6],
                'subscription_type': customer[7],
                'total_orders': customer[8] or 0,
                'total_spent': float(customer[9] or 0)
            })
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'customers': customer_data,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total_count,
                'total_pages': (total_count + per_page - 1) // per_page
            }
        })
        
    except Exception as e:
        print(f"Get customers error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Order Management Routes -----------
@app.route('/admin/orders')
@admin_login_required
def manage_orders():
    """Manage all orders"""
    return render_template('admin/manage_orders.html')

@app.route('/api/admin/orders', methods=['GET'])
@admin_login_required
def api_get_orders():
    """Get orders with filtering and pagination"""
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 20))
        status = request.args.get('status', 'all')
        date_from = request.args.get('date_from', '')
        date_to = request.args.get('date_to', '')
        search = request.args.get('search', '').strip()
        
        offset = (page - 1) * per_page
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Build query
        query = """
            SELECT o.order_id, o.customer_id, c.first_name || ' ' || c.last_name as customer_name,
                   o.driver_id, d.first_name || ' ' || d.last_name as driver_name,
                   o.total_amount, o.status, o.created_at, o.delivery_address,
                   o.fuel_type, o.fuel_quantity
            FROM orders o
            LEFT JOIN customers c ON o.customer_id = c.customer_id
            LEFT JOIN drivers d ON o.driver_id = d.driver_id
            WHERE 1=1
        """
        params = []
        
        # Apply filters
        if status != 'all':
            query += " AND o.status = %s"
            params.append(status)
        
        if date_from:
            query += " AND DATE(o.created_at) >= %s"
            params.append(date_from)
        
        if date_to:
            query += " AND DATE(o.created_at) <= %s"
            params.append(date_to)
        
        if search:
            query += """
                AND (c.first_name ILIKE %s OR c.last_name ILIKE %s 
                     OR c.email ILIKE %s OR c.phone ILIKE %s
                     OR d.first_name ILIKE %s OR d.last_name ILIKE %s
                     OR o.order_id::TEXT ILIKE %s)
            """
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term, search_term, 
                          search_term, search_term, search_term])
        
        # Add ordering
        query += " ORDER BY o.created_at DESC"
        
        # Get total count
        count_query = f"SELECT COUNT(*) FROM ({query}) as subquery"
        cursor.execute(count_query, params)
        total_count = cursor.fetchone()[0] or 0
        
        # Add pagination
        query += " LIMIT %s OFFSET %s"
        params.extend([per_page, offset])
        
        cursor.execute(query, params)
        orders = cursor.fetchall()
        
        # Format response
        order_data = []
        for order in orders:
            order_data.append({
                'id': order[0],
                'customer_id': order[1],
                'customer_name': order[2],
                'driver_id': order[3],
                'driver_name': order[4],
                'total_amount': float(order[5] or 0),
                'status': order[6],
                'created_at': order[7].strftime('%Y-%m-%d %H:%M') if order[7] else '',
                'delivery_address': order[8],
                'fuel_type': order[9],
                'fuel_quantity': float(order[10] or 0)
            })
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'success': True,
            'orders': order_data,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total_count,
                'total_pages': (total_count + per_page - 1) // per_page
            }
        })
        
    except Exception as e:
        print(f"Get orders error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Analytics & Reports Routes -----------
@app.route('/admin/analytics')
@admin_login_required
def analytics():
    """Analytics dashboard"""
    return render_template('admin/analytics.html')

@app.route('/api/admin/analytics/overview')
@admin_login_required
def api_analytics_overview():
    """Get analytics overview data"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Time period (last 30 days by default)
        days = int(request.args.get('days', 30))
        
        # Revenue trends
        cursor.execute("""
            SELECT DATE(created_at) as date,
                   COUNT(*) as order_count,
                   COALESCE(SUM(total_amount), 0) as revenue
            FROM orders
            WHERE created_at >= CURRENT_DATE - INTERVAL %s DAY
            GROUP BY DATE(created_at)
            ORDER BY date
        """, (days,))
        
        revenue_data = cursor.fetchall()
        
        # Order status distribution
        cursor.execute("""
            SELECT status, COUNT(*) as count
            FROM orders
            WHERE created_at >= CURRENT_DATE - INTERVAL %s DAY
            GROUP BY status
        """, (days,))
        
        status_data = cursor.fetchall()
        
        # Top customers
        cursor.execute("""
            SELECT c.customer_id, c.first_name || ' ' || c.last_name as name,
                   COUNT(o.order_id) as order_count,
                   COALESCE(SUM(o.total_amount), 0) as total_spent
            FROM customers c
            JOIN orders o ON c.customer_id = o.customer_id
            WHERE o.created_at >= CURRENT_DATE - INTERVAL %s DAY
            GROUP BY c.customer_id, c.first_name, c.last_name
            ORDER BY total_spent DESC
            LIMIT 10
        """, (days,))
        
        top_customers = cursor.fetchall()
        
        # Top drivers
        cursor.execute("""
            SELECT d.driver_id, d.first_name || ' ' || d.last_name as name,
                   COUNT(o.order_id) as order_count,
                   COALESCE(SUM(o.total_amount), 0) as total_earnings
            FROM drivers d
            JOIN orders o ON d.driver_id = o.driver_id
            WHERE o.created_at >= CURRENT_DATE - INTERVAL %s DAY
            GROUP BY d.driver_id, d.first_name, d.last_name
            ORDER BY total_earnings DESC
            LIMIT 10
        """, (days,))
        
        top_drivers = cursor.fetchall()
        
        # Fuel type distribution
        cursor.execute("""
            SELECT fuel_type, COUNT(*) as order_count,
                   COALESCE(SUM(fuel_quantity), 0) as total_quantity
            FROM orders
            WHERE created_at >= CURRENT_DATE - INTERVAL %s DAY
            GROUP BY fuel_type
        """, (days,))
        
        fuel_data = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        # Format response
        response = {
            'revenue_trend': [
                {
                    'date': row[0].strftime('%Y-%m-%d') if row[0] else '',
                    'orders': row[1] or 0,
                    'revenue': float(row[2] or 0)
                } for row in revenue_data
            ],
            'order_status': [
                {
                    'status': row[0],
                    'count': row[1] or 0
                } for row in status_data
            ],
            'top_customers': [
                {
                    'id': row[0],
                    'name': row[1],
                    'orders': row[2] or 0,
                    'total_spent': float(row[3] or 0)
                } for row in top_customers
            ],
            'top_drivers': [
                {
                    'id': row[0],
                    'name': row[1],
                    'orders': row[2] or 0,
                    'total_earnings': float(row[3] or 0)
                } for row in top_drivers
            ],
            'fuel_distribution': [
                {
                    'type': row[0],
                    'orders': row[1] or 0,
                    'quantity': float(row[2] or 0)
                } for row in fuel_data
            ]
        }
        
        return jsonify({'success': True, 'data': response})
        
    except Exception as e:
        print(f"Analytics error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# ----------- System Settings Routes -----------
@app.route('/admin/settings')
@admin_login_required
def system_settings():
    """System settings management"""
    return render_template('admin/settings.html')

@app.route('/api/admin/settings', methods=['GET', 'PUT'])
@admin_login_required
def api_system_settings():
    """Get or update system settings"""
    if request.method == 'GET':
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # Get all settings
            cursor.execute("SELECT setting_key, setting_value, setting_type FROM system_settings")
            settings = cursor.fetchall()
            
            cursor.close()
            conn.close()
            
            # Group settings by type
            settings_data = {}
            for setting in settings:
                key = setting[0]
                value = setting[1]
                setting_type = setting[2]
                
                # Convert value based on type
                if setting_type == 'boolean':
                    value = value.lower() == 'true'
                elif setting_type == 'number':
                    try:
                        value = float(value)
                    except:
                        value = 0
                elif setting_type == 'json':
                    try:
                        value = json.loads(value)
                    except:
                        value = {}
                
                settings_data[key] = value
            
            return jsonify({'success': True, 'settings': settings_data})
            
        except Exception as e:
            print(f"Get settings error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500
    
    elif request.method == 'PUT':
        try:
            data = request.get_json()
            
            if not data:
                return jsonify({'success': False, 'message': 'No data provided'}), 400
            
            conn = get_db_connection()
            cursor = conn.cursor()
            
            for key, value in data.items():
                # Get setting type
                cursor.execute("SELECT setting_type FROM system_settings WHERE setting_key = %s", (key,))
                setting = cursor.fetchone()
                
                if not setting:
                    continue
                
                setting_type = setting[0]
                
                # Convert value to string based on type
                if setting_type == 'boolean':
                    value_str = 'true' if value else 'false'
                elif setting_type == 'json':
                    value_str = json.dumps(value)
                else:
                    value_str = str(value)
                
                # Update setting
                cursor.execute("""
                    UPDATE system_settings 
                    SET setting_value = %s, updated_at = %s, updated_by = %s
                    WHERE setting_key = %s
                """, (value_str, datetime.now(), session['admin_id'], key))
            
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({'success': True, 'message': 'Settings updated successfully'})
            
        except Exception as e:
            print(f"Update settings error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Support & Notifications -----------
@app.route('/admin/support')
@admin_login_required
def support_requests():
    """Support requests management"""
    return render_template('admin/support.html')

@app.route('/admin/notifications')
@admin_login_required
def notifications():
    """Notifications management"""
    return render_template('admin/notifications.html')

@app.route('/api/admin/notifications', methods=['GET', 'PUT'])
@admin_login_required
def api_notifications():
    """Get or update notifications"""
    if request.method == 'GET':
        try:
            page = int(request.args.get('page', 1))
            per_page = int(request.args.get('per_page', 20))
            unread_only = request.args.get('unread_only', 'false') == 'true'
            
            offset = (page - 1) * per_page
            
            conn = get_db_connection()
            cursor = conn.cursor()
            
            query = """
                SELECT notification_id, title, notification_type, message, created_at, is_read
                FROM admin_notifications
                WHERE admin_id = %s
            """
            params = [session['admin_id']]
            
            if unread_only:
                query += " AND is_read = FALSE"
            
            query += " ORDER BY created_at DESC"
            
            # Get total count
            count_query = f"SELECT COUNT(*) FROM ({query}) as subquery"
            cursor.execute(count_query, params)
            total_count = cursor.fetchone()[0] or 0
            
            # Add pagination
            query += " LIMIT %s OFFSET %s"
            params.extend([per_page, offset])
            
            cursor.execute(query, params)
            notifications = cursor.fetchall()
            
            cursor.close()
            conn.close()
            
            # Format response
            notification_data = []
            for notif in notifications:
                notification_data.append({
                    'id': notif[0],
                    'title': notif[1],
                    'message': notif[2],
                    'type': notif[3],
                    'created_at': notif[4].strftime('%Y-%m-%d %H:%M') if notif[4] else '',
                    'is_read': notif[5]
                })
            
            return jsonify({
                'success': True,
                'notifications': notification_data,
                'pagination': {
                    'page': page,
                    'per_page': per_page,
                    'total': total_count,
                    'total_pages': (total_count + per_page - 1) // per_page
                }
            })
            
        except Exception as e:
            print(f"Get notifications error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500
    
    elif request.method == 'PUT':
        try:
            data = request.get_json()
            notification_id = data.get('notification_id')
            mark_all_read = data.get('mark_all_read', False)
            
            conn = get_db_connection()
            cursor = conn.cursor()
            
            if mark_all_read:
                # Mark all as read
                cursor.execute("""
                    UPDATE admin_notifications 
                    SET is_read = TRUE, read_at = %s
                    WHERE admin_id = %s AND is_read = FALSE
                """, (datetime.now(), session['admin_id']))
            elif notification_id:
                # Mark single as read
                cursor.execute("""
                    UPDATE admin_notifications 
                    SET is_read = TRUE, read_at = %s
                    WHERE notification_id = %s AND admin_id = %s
                """, (datetime.now(), notification_id, session['admin_id']))
            else:
                cursor.close()
                conn.close()
                return jsonify({'success': False, 'message': 'Notification ID required'}), 400
            
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({'success': True, 'message': 'Notifications updated'})
            
        except Exception as e:
            print(f"Update notifications error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Admin Management -----------
@app.route('/admin/admins')
@super_admin_required
def manage_admins():
    """Manage admin users"""
    return render_template('admin/manage_admins.html')

@app.route('/api/admin/admins', methods=['GET', 'POST'])
@super_admin_required
def api_admins():
    """Get or create admin users"""
    if request.method == 'GET':
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT admin_id, username, full_name, email, role, is_active, 
                       last_login, created_at
                FROM admin_users
                ORDER BY created_at DESC
            """)
            
            admins = cursor.fetchall()
            
            admin_data = []
            for admin in admins:
                admin_data.append({
                    'id': admin[0],
                    'username': admin[1],
                    'full_name': admin[2],
                    'email': admin[3],
                    'role': admin[4],
                    'is_active': admin[5],
                    'last_login': admin[6].strftime('%Y-%m-%d %H:%M') if admin[6] else 'Never',
                    'created_at': admin[7].strftime('%Y-%m-%d %H:%M') if admin[7] else ''
                })
            
            cursor.close()
            conn.close()
            
            return jsonify({'success': True, 'admins': admin_data})
            
        except Exception as e:
            print(f"Get admins error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500
    
    elif request.method == 'POST':
        try:
            data = request.get_json()
            
            # Validate required fields
            required_fields = ['username', 'full_name', 'email', 'role', 'password']
            for field in required_fields:
                if not data.get(field):
                    return jsonify({'success': False, 'message': f'{field} is required'}), 400
            
            username = data['username'].strip()
            email = data['email'].strip().lower()
            
            conn = get_db_connection()
            cursor = conn.cursor()
            
            # Check if username or email exists
            cursor.execute("""
                SELECT admin_id FROM admin_users 
                WHERE username = %s OR email = %s
            """, (username, email))
            
            if cursor.fetchone():
                cursor.close()
                conn.close()
                return jsonify({'success': False, 'message': 'Username or email already exists'}), 400
            
            # Hash password
            password_hash = hash_password(data['password'])
            
            # Create admin
            cursor.execute("""
                INSERT INTO admin_users (username, full_name, email, role, password_hash, created_by)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING admin_id
            """, (username, data['full_name'], email, data['role'], password_hash, session['admin_id']))
            
            admin_id = cursor.fetchone()[0]
            
            # Log activity
            cursor.execute("""
                INSERT INTO admin_activity_logs (admin_id, activity_type, details, ip_address)
                VALUES (%s, 'create_admin', %s, %s)
            """, (session['admin_id'], 
                  f"Created admin {username} ({data['full_name']})",
                  request.remote_addr))
            
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({
                'success': True, 
                'message': 'Admin created successfully',
                'admin_id': admin_id
            })
            
        except Exception as e:
            print(f"Create admin error: {e}")
            return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Reports & Exports -----------
@app.route('/admin/reports')
@admin_login_required
def reports():
    """Generate reports"""
    return render_template('admin/reports.html')

@app.route('/api/admin/reports/generate', methods=['POST'])
@admin_login_required
def generate_report():
    """Generate report data"""
    try:
        data = request.get_json()
        report_type = data.get('type')
        start_date = data.get('start_date')
        end_date = data.get('end_date')
        
        if not report_type:
            return jsonify({'success': False, 'message': 'Report type required'}), 400
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        report_data = {}
        
        if report_type == 'orders':
            cursor.execute("""
                SELECT DATE(created_at) as date,
                       COUNT(*) as total_orders,
                       COALESCE(SUM(total_amount), 0) as total_revenue,
                       AVG(total_amount) as avg_order_value
                FROM orders
                WHERE created_at BETWEEN %s AND %s
                GROUP BY DATE(created_at)
                ORDER BY date
            """, (start_date, end_date))
            
            orders = cursor.fetchall()
            
            report_data = {
                'headers': ['Date', 'Total Orders', 'Total Revenue', 'Average Order Value'],
                'rows': [
                    [
                        row[0].strftime('%Y-%m-%d') if row[0] else '',
                        row[1] or 0,
                        float(row[2] or 0),
                        float(row[3] or 0)
                    ] for row in orders
                ]
            }
        
        elif report_type == 'customers':
            cursor.execute("""
                SELECT c.first_name || ' ' || c.last_name as customer_name,
                       c.email, c.phone, c.created_at,
                       COUNT(o.order_id) as total_orders,
                       COALESCE(SUM(o.total_amount), 0) as total_spent
                FROM customers c
                LEFT JOIN orders o ON c.customer_id = o.customer_id
                WHERE o.created_at BETWEEN %s AND %s
                GROUP BY c.customer_id, c.first_name, c.last_name, c.email, c.phone, c.created_at
                ORDER BY total_spent DESC
            """, (start_date, end_date))
            
            customers = cursor.fetchall()
            
            report_data = {
                'headers': ['Customer Name', 'Email', 'Phone', 'Joined Date', 'Total Orders', 'Total Spent'],
                'rows': [
                    [
                        row[0],
                        row[1],
                        row[2],
                        row[3].strftime('%Y-%m-%d') if row[3] else '',
                        row[4] or 0,
                        float(row[5] or 0)
                    ] for row in customers
                ]
            }
        
        elif report_type == 'drivers':
            cursor.execute("""
                SELECT d.first_name || ' ' || d.last_name as driver_name,
                       d.email, d.phone, d.vehicle_make || ' ' || d.vehicle_model as vehicle,
                       COUNT(o.order_id) as total_deliveries,
                       COALESCE(SUM(o.total_amount), 0) as total_earnings
                FROM drivers d
                LEFT JOIN orders o ON d.driver_id = o.driver_id
                WHERE o.created_at BETWEEN %s AND %s
                GROUP BY d.driver_id, d.first_name, d.last_name, d.email, d.phone, d.vehicle_make, d.vehicle_model
                ORDER BY total_earnings DESC
            """, (start_date, end_date))
            
            drivers = cursor.fetchall()
            
            report_data = {
                'headers': ['Driver Name', 'Email', 'Phone', 'Vehicle', 'Total Deliveries', 'Total Earnings'],
                'rows': [
                    [
                        row[0],
                        row[1],
                        row[2],
                        row[3],
                        row[4] or 0,
                        float(row[5] or 0)
                    ] for row in drivers
                ]
            }
        
        cursor.close()
        conn.close()
        
        return jsonify({'success': True, 'data': report_data})
        
    except Exception as e:
        print(f"Generate report error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500

# ----------- Activity Logs -----------
@app.route('/admin/activity-logs')
@admin_login_required
def activity_logs():
    """View admin activity logs"""
    return render_template('admin/activity_logs.html')

@app.route('/api/admin/activity-logs', methods=['GET'])
@admin_login_required
def api_activity_logs():
    """Get activity logs"""
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 50))
        admin_id = request.args.get('admin_id', '')
        activity_type = request.args.get('activity_type', '')
        
        offset = (page - 1) * per_page
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        query = """
            SELECT al.log_id, al.admin_id, au.username, al.activity_type, 
                   al.details, al.ip_address, al.user_agent, al.created_at
            FROM admin_activity_logs al
            LEFT JOIN admin_users au ON al.admin_id = au.admin_id
            WHERE 1=1
        """
        params = []
        
        if admin_id:
            query += " AND al.admin_id = %s"
            params.append(admin_id)
        
        if activity_type:
            query += " AND al.activity_type = %s"
            params.append(activity_type)
        
        query += " ORDER BY al.created_at DESC"
        
        # Get total count
        count_query = f"SELECT COUNT(*) FROM ({query}) as subquery"
        cursor.execute(count_query, params)
        total_count = cursor.fetchone()[0] or 0
        
        # Add pagination
        query += " LIMIT %s OFFSET %s"
        params.extend([per_page, offset])
        
        cursor.execute(query, params)
        logs = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        # Format response
        log_data = []
        for log in logs:
            log_data.append({
                'id': log[0],
                'admin_id': log[1],
                'admin_username': log[2],
                'activity_type': log[3],
                'details': log[4],
                'ip_address': log[5],
                'user_agent': log[6],
                'created_at': log[7].strftime('%Y-%m-%d %H:%M:%S') if log[7] else ''
            })
        
        return jsonify({
            'success': True,
            'logs': log_data,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total_count,
                'total_pages': (total_count + per_page - 1) // per_page
            }
        })
        
    except Exception as e:
        print(f"Get activity logs error: {e}")
        return jsonify({'success': False, 'message': str(e)}), 500
    
# ---------------- Error Handlers ---------------- #

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html', current_year=datetime.now().year), 404

@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html', current_year=datetime.now().year), 403

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html', current_year=datetime.now().year), 500

@app.errorhandler(Exception)
def all_exception_handler(e):
    # Catch-all for any unexpected errors
    print(f"Unexpected error: {e}")
    return render_template('500.html', current_year=datetime.now().year), 500
    
    
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
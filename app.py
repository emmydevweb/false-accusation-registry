import os
import datetime
import json
import uuid

from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin, LoginManager, login_required, current_user, login_user, logout_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import exc # Import for handling potential database errors

# ==============================================================================
# 1. CONFIGURATION AND INITIALIZATION
# ==============================================================================

# Set configuration values
UPLOAD_FOLDER = 'static/uploads'
# Ensure the upload folder exists
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# Flask App Initialization
app = Flask(__name__, static_folder='static', static_url_path='/static') 
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24))
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# CRITICAL FIX: Use environment variable for database URL 
database_url = os.environ.get('DATABASE_URL', 'sqlite:///app.db')

# Ensure the PostgreSQL URL uses 'postgresql' not 'postgres' for SQLAlchemy compatibility
if database_url.startswith('postgres://'):
    database_url = database_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = database_url

db = SQLAlchemy(app)

# Flask-Login Initialization
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'admin_login'

@login_manager.user_loader
def load_user(user_id):
    return AdminUser.query.get(int(user_id))

# ==============================================================================
# 2. UTILITY FUNCTIONS
# ==============================================================================

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'mp4', 'mov', 'avi', 'webm', 'mp3', 'wav', 'ogg', 'pdf', 'doc', 'docx', 'txt'}

def allowed_file(filename):
    """Checks if a file extension is allowed."""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def create_unique_filename(filename):
    """Generates a unique filename using UUID and preserves the original extension."""
    if not filename:
        return None
    extension = filename.rsplit('.', 1)[1].lower()
    unique_name = str(uuid.uuid4())
    return f"{unique_name}.{extension}"

def delete_file_from_disk(filepath):
    """Safely deletes a file from the disk if it exists."""
    if not filepath:
        return True # Nothing to delete
    
    full_path = os.path.join(app.config['UPLOAD_FOLDER'], filepath)
    if os.path.exists(full_path) and os.path.isfile(full_path):
        try:
            os.remove(full_path)
            return True
        except Exception as e:
            # Log the exception for debugging file system issues
            print(f"Error deleting file {full_path}: {e}")
            return False
    return False

# ==============================================================================
# 3. DATABASE MODELS
# ==============================================================================

class AdminUser(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Record(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    accuser_name = db.Column(db.String(200), nullable=False)
    description_text = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(50), default='Pending') # Status must match: 'Pending', 'Verified', 'Rejected'
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    
    # New fields for Location and Date of Incident
    location_of_incident = db.Column(db.String(255), nullable=True) 
    date_of_incident = db.Column(db.String(50), nullable=True) # Stored as a string (YYYY-MM-DD or text)
    
    # File Paths
    accuser_picture_filename = db.Column(db.String(255), nullable=True)
    # Stores a JSON string of a list of filenames
    evidence_files_json = db.Column(db.Text, default='[]') 
    
    # Social Media Fields
    mobile_number = db.Column(db.String(50), nullable=True)
    x_handle = db.Column(db.String(100), nullable=True) # X (Twitter)
    facebook_handle = db.Column(db.String(200), nullable=True) # Facebook Link/Handle
    instagram_handle = db.Column(db.String(100), nullable=True)
    tiktok_handle = db.Column(db.String(100), nullable=True)
    snapchat_handle = db.Column(db.String(100), nullable=True)

    def get_evidence_files(self):
        """Returns the list of evidence filenames from the JSON string."""
        try:
            return json.loads(self.evidence_files_json)
        except json.JSONDecodeError:
            return []
    
    def set_evidence_files(self, file_list):
        """Sets the evidence files from a list, ensuring it's stored as a JSON string."""
        self.evidence_files_json = json.dumps(file_list)

    def add_evidence_file(self, filename):
        files = self.get_evidence_files()
        files.append(filename)
        self.set_evidence_files(files)
        
    def remove_evidence_file(self, filename):
        files = self.get_evidence_files()
        if filename in files:
            files.remove(filename)
            self.set_evidence_files(files)
            return True
        return False
        
    def __repr__(self):
        return f'<Record {self.accuser_name}>'

# ==============================================================================
# 4. ROUTES (VIEW FUNCTIONS)
# ==============================================================================

# --- Public Routes ---

@app.route('/')
def index():
    """Public Register page - Displays Verified records only."""
    # Ensure query uses the correct status string 'Verified'
    records = Record.query.filter_by(status='Verified').order_by(Record.created_at.desc()).all()
    
    # Prepare the running text content
    running_text_content = "SAY NO TO RAPE! SAY NO TO FALSE RAPE ACCUSATIONS! " * 5

    # Pass the built-in datetime module for use in the footer
    return render_template('index.html', 
                           records=records, 
                           running_text_content=running_text_content,
                           datetime=datetime)


@app.route('/record/<int:record_id>')
def record_detail(record_id):
    """Public detail page for a single record."""
    record = Record.query.get_or_404(record_id)
    # IMPORTANT: Only show details if the record is 'Verified'
    if record.status != 'Verified' and not current_user.is_authenticated:
        abort(404) 
    
    # Pass the evidence files as a semicolon-separated string for HTML parsing.
    evidence_string = ";".join(record.get_evidence_files())

    return render_template('record_detail.html', 
                           record=record,
                           evidence_string=evidence_string) # Pass the string to be compatible with HTML


# --- Admin Authentication Routes ---

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if current_user.is_authenticated:
        return redirect(url_for('admin_manage'))
        
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = AdminUser.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            login_user(user)
            flash('Login successful!', 'success')
            return redirect(url_for('admin_manage'))
        else:
            flash('Invalid username or password.', 'danger')
            
    return render_template('admin_login.html')

@app.route('/admin/logout')
@login_required
def admin_logout():
    """Admin logout route."""
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('admin_login'))


# --- Admin Management and CRUD Routes (Record Creation) ---

@app.route('/admin/manage', methods=['GET', 'POST'])
@login_required
def admin_manage():
    if request.method == 'POST':
        try:
            # --- Handle New Record Creation ---
            # 1. Get required fields
            accuser_name = request.form.get('accuser_name')
            description_text = request.form.get('description_text')
            
            # New fields from form
            location_of_incident = request.form.get('location_of_incident')
            date_of_incident = request.form.get('date_of_incident')

            # 2. Get optional social media fields
            # Use 'or None' to correctly handle empty strings from the form
            mobile_number = request.form.get('mobile_number') or None
            x_handle = request.form.get('x_handle') or None
            facebook_handle = request.form.get('facebook_handle') or None
            instagram_handle = request.form.get('instagram_handle') or None
            tiktok_handle = request.form.get('tiktok_handle') or None
            snapchat_handle = request.form.get('snapchat_handle') or None
            
            if not accuser_name or not description_text:
                flash('Accuser Name and Description are required fields.', 'danger')
                return redirect(url_for('admin_manage'))

            # 3. Handle Accuser Picture Upload (Single File)
            accuser_picture_filename = None
            if 'accuser_picture' in request.files:
                file = request.files['accuser_picture']
                if file and allowed_file(file.filename) and file.filename != '':
                    filename = secure_filename(file.filename)
                    accuser_picture_filename = create_unique_filename(filename)
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], accuser_picture_filename))
            
            # 4. Handle Evidence Files Upload (Multiple Files)
            evidence_files = []
            if 'evidence_files' in request.files:
                files = request.files.getlist('evidence_files')
                for file in files:
                    if file and allowed_file(file.filename) and file.filename != '':
                        filename = secure_filename(file.filename)
                        unique_filename = create_unique_filename(filename)
                        file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
                        evidence_files.append(unique_filename)

            # 5. Create new Record object and save to DB
            new_record = Record(
                accuser_name=accuser_name,
                description_text=description_text,
                
                # Save new fields
                location_of_incident=location_of_incident or None,
                date_of_incident=date_of_incident or None,
                
                accuser_picture_filename=accuser_picture_filename,
                evidence_files_json=json.dumps(evidence_files),
                
                # Save social media fields
                mobile_number=mobile_number,
                x_handle=x_handle,
                facebook_handle=facebook_handle,
                instagram_handle=instagram_handle,
                tiktok_handle=tiktok_handle,
                snapchat_handle=snapchat_handle,
                status='Pending' # New records start as Pending
            )

            db.session.add(new_record)
            db.session.commit()
            flash('New record submitted successfully and is awaiting verification.', 'success')
            return redirect(url_for('admin_manage'))
            
        except Exception as e:
            # Handle any failure (file save error, database error, etc.)
            db.session.rollback()
            # Print the error for debugging
            print(f"Error saving new record: {e}") 
            flash(f'An error occurred while saving the record. Please try again.', 'danger')
            return redirect(url_for('admin_manage'))

    # --- Handle READ (Display Existing Records) ---
    records = Record.query.order_by(Record.created_at.desc()).all()
    return render_template('admin_manage.html', records=records)


@app.route('/admin/edit/<int:record_id>', methods=['GET', 'POST'])
@login_required
def admin_edit(record_id):
    """Admin page to edit a specific record."""
    record = Record.query.get_or_404(record_id)
    
    if request.method == 'POST':
        try:
            # --- CRITICAL FIX: Handle Record Update ---
            
            # 1. Capture and validate basic fields
            accuser_name = request.form.get('accuser_name')
            # Use a robust way to get the description text
            description_text = request.form.get('description_text_edit') or request.form.get('description_text')

            if not accuser_name or not description_text:
                flash('Accuser Name and Description are required fields for update.', 'danger')
                return redirect(url_for('admin_edit', record_id=record_id))

            # Update the record object with form data
            record.accuser_name = accuser_name
            record.description_text = description_text
            
            # FIX: Use 'or None' to convert empty strings from form to Python None for DB compatibility
            record.location_of_incident = request.form.get('location_of_incident') or None
            record.date_of_incident = request.form.get('date_of_incident') or None
            
            # Update the status from the form
            status_update = request.form.get('status')
            if status_update in ['Pending', 'Verified', 'Rejected']:
                record.status = status_update 
            
            # 2. Update social media fields - FIX: Using 'or None' here prevents data loss
            record.mobile_number = request.form.get('mobile_number') or None
            record.x_handle = request.form.get('x_handle') or None
            record.facebook_handle = request.form.get('facebook_handle') or None
            record.instagram_handle = request.form.get('instagram_handle') or None
            record.tiktok_handle = request.form.get('tiktok_handle') or None
            record.snapchat_handle = request.form.get('snapchat_handle') or None
            
            # 3. Handle NEW Accuser Picture Upload
            if 'accuser_picture' in request.files:
                file = request.files['accuser_picture']
                if file and allowed_file(file.filename) and file.filename != '':
                    
                    # Delete old file before saving new one
                    if record.accuser_picture_filename:
                        delete_file_from_disk(record.accuser_picture_filename)
                        
                    # Save new file
                    filename = secure_filename(file.filename)
                    unique_filename = create_unique_filename(filename)
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
                    record.accuser_picture_filename = unique_filename
                        
            # 4. Handle NEW Evidence Files Upload
            if 'new_evidence_files' in request.files:
                files = request.files.getlist('new_evidence_files')
                for file in files:
                    if file and allowed_file(file.filename) and file.filename != '':
                        filename = secure_filename(file.filename)
                        unique_filename = create_unique_filename(filename)
                        file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
                        record.add_evidence_file(unique_filename) # Append to JSON list
                        
            # 5. COMMIT CHANGES TO DATABASE
            db.session.commit()
            flash('Record updated successfully!', 'success')
            return redirect(url_for('admin_edit', record_id=record_id))
            
        except Exception as e:
            db.session.rollback()
            # Print the error for debugging
            print(f"Error updating record: {e}")
            flash(f'An error occurred during update. Check your terminal for specific error details.', 'danger')

    # GET request for the edit page
    return render_template('admin_edit.html', record=record)


@app.route('/admin/delete_picture/<int:record_id>', methods=['GET', 'POST'])
@login_required
def admin_delete_picture(record_id):
    """Deletes only the accuser picture associated with the record."""
    record = Record.query.get_or_404(record_id)
    if record.accuser_picture_filename:
        try:
            # FIX: The logic here is correct: delete from disk, set to None, commit
            if delete_file_from_disk(record.accuser_picture_filename):
                record.accuser_picture_filename = None
                db.session.commit()
                flash('Accuser Picture deleted successfully.', 'warning')
            else:
                flash('Error deleting picture file from disk. Check server logs.', 'danger')
        except Exception as e:
            db.session.rollback()
            print(f"Database error during picture deletion: {e}")
            flash('Database error during picture deletion.', 'danger')
    return redirect(url_for('admin_edit', record_id=record_id))


@app.route('/admin/delete_file/<int:record_id>/<filename>', methods=['POST'])
@login_required
def admin_delete_file(record_id, filename):
    """Deletes a single evidence file from an existing record."""
    record = Record.query.get_or_404(record_id)
    try:
        # 1. Remove from DB's JSON list
        if record.remove_evidence_file(filename):
            # 2. Delete file from disk
            if delete_file_from_disk(filename):
                # 3. Commit only if both succeed
                db.session.commit()
                flash(f'Evidence file "{filename}" deleted successfully.', 'warning')
            else:
                # If disk delete fails, try to roll back the DB change
                db.session.rollback()
                flash(f'Error deleting evidence file "{filename}" from disk. Please check file permissions.', 'danger')
        else:
            flash(f'Evidence file "{filename}" not found in record data.', 'danger')
    except Exception as e:
        db.session.rollback()
        print(f"Database error during evidence file deletion: {e}")
        flash(f'Database error during evidence file deletion.', 'danger')
    return redirect(url_for('admin_edit', record_id=record_id))


@app.route('/admin/delete/<int:record_id>', methods=['POST'])
@login_required
def admin_delete(record_id):
    """Deletes a record and all its associated files."""
    record = Record.query.get_or_404(record_id)
    try:
        if record.accuser_picture_filename:
            delete_file_from_disk(record.accuser_picture_filename)
        for filename in record.get_evidence_files():
            delete_file_from_disk(filename)
            
        db.session.delete(record)
        db.session.commit()
        flash(f'Record #{record_id} and all associated files deleted successfully.', 'warning')
        
    except Exception as e:
        db.session.rollback()
        print(f"Error deleting record: {e}")
        flash(f'Error deleting record. Database operation failed.', 'danger')
        
    return redirect(url_for('admin_manage'))


# ==============================================================================
# 5. SETUP AND RUN
# ==============================================================================

def setup_database_and_admin():
    """Initializes the database and creates the default admin user if one doesn't exist."""
    with app.app_context():
        
        # This function attempts to connect and create tables. 
        try:
            db.create_all()
        except exc.SQLAlchemyError as e:
            print(f"!!! CRITICAL DB ERROR: Failed to create database tables. Check your DATABASE_URL environment variable. Error: {e}")
            
        # CRITICAL FIX: Delete ALL records if the DB is ephemeral (happens on every deploy/restart)
        if database_url.startswith('sqlite:///') and os.environ.get('RENDER_EXTERNAL_HOSTNAME'):
             # This means you are deployed on Render (or similar) but still using SQLite.
             # We assume all data is test data that should be cleared.
             try:
                 num_deleted = Record.query.delete()
                 db.session.commit()
                 print(f"--- WARNING: Cleared {num_deleted} records from ephemeral SQLite DB ---")
             except Exception:
                 db.session.rollback()


        # Create default admin user
        if AdminUser.query.filter_by(username='admin').first() is None:
            admin_user = AdminUser(username='admin')
            admin_user.set_password('password') 
            db.session.add(admin_user)
            db.session.commit()
            print("\n--- DEFAULT ADMIN USER CREATED ---")
            print("Username: admin")
            print("Password: password")
            print("----------------------------------\n")

if __name__ == '__main__':
    setup_database_and_admin()
    app.run(debug=True)

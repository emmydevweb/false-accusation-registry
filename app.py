import os
import datetime
import json
import uuid 

from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin, LoginManager, login_required, current_user, login_user, logout_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# Optional: PIL for Image processing (not strictly necessary for this project, but kept for completeness)
try:
    from PIL import Image, ImageDraw
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False


# ==============================================================================
# 1. CONFIGURATION AND INITIALIZATION
# ==============================================================================

# Set configuration values
UPLOAD_FOLDER = 'static/uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'mp4', 'mov', 'avi', 'webm', 'mp3', 'wav', 'ogg', 'pdf', 'doc', 'docx', 'txt'}

# Ensure the upload folder exists
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# Flask App Initialization
# CRITICAL FIX: Ensure static_url_path is set for robust CSS loading
app = Flask(__name__, static_folder='static', static_url_path='/static') 
app.config['SECRET_KEY'] = os.urandom(24) 
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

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
    # Build the full path to the file inside the UPLOAD_FOLDER
    full_path = os.path.join(app.config['UPLOAD_FOLDER'], filepath)
    if os.path.exists(full_path) and os.path.isfile(full_path):
        try:
            os.remove(full_path)
            return True
        except Exception as e:
            # print(f"Error deleting file {full_path}: {e}") # Optional: keep for debugging
            return False
    return False

# ==============================================================================
# 3. DATABASE MODELS
# ==============================================================================

class AdminUser(UserMixin, db.Model):
    """Model for the administrative user."""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Record(db.Model):
    """Model for the false accusation record."""
    id = db.Column(db.Integer, primary_key=True)
    accuser_name = db.Column(db.String(200), nullable=False)
    description_text = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(50), default='Pending') # Pending, Verified, Rejected
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    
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
        """Returns the list of evidence filenames."""
        try:
            return json.loads(self.evidence_files_json)
        except json.JSONDecodeError:
            return []
    
    def add_evidence_file(self, filename):
        """Adds a new filename to the evidence list."""
        files = self.get_evidence_files()
        files.append(filename)
        self.evidence_files_json = json.dumps(files)
        
    def remove_evidence_file(self, filename):
        """Removes a specific filename from the evidence list."""
        files = self.get_evidence_files()
        if filename in files:
            files.remove(filename)
            self.evidence_files_json = json.dumps(files)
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
    # FIX: Ensure we only query for 'Verified' records
    records = Record.query.filter_by(status='Verified').order_by(Record.created_at.desc()).all()
    
    # Prepare the running text content
    running_text_content = "SAY NO TO RAPE! SAY NO TO FALSE RAPE ACCUSATIONS! " * 5

    # FIX: Ensure 'datetime' object is passed to the template for footer copyright
    return render_template('index.html', 
                           records=records, 
                           running_text_content=running_text_content,
                           datetime=datetime)


@app.route('/record/<int:record_id>')
def record_detail(record_id):
    """Public detail page for a single record."""
    record = Record.query.get_or_404(record_id)
    # IMPORTANT: Only show details if the record is Verified
    if record.status != 'Verified' and not current_user.is_authenticated:
        flash('This record is currently not public.', 'info')
        return redirect(url_for('index'))
    
    return render_template('record_detail.html', record=record)


# --- Admin Authentication Routes ---

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    """Admin login page."""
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


# --- Admin Management and CRUD Routes ---

@app.route('/admin/manage', methods=['GET', 'POST'])
@login_required
def admin_manage():
    """Admin management dashboard - handles CREATE and READ."""
    
    if request.method == 'POST':
        try:
            # --- Handle New Record Creation ---
            
            # 1. Get required fields
            accuser_name = request.form.get('accuser_name')
            description_text = request.form.get('description_text')
            
            # 2. Get optional social media fields
            mobile_number = request.form.get('mobile_number')
            x_handle = request.form.get('x_handle')
            facebook_handle = request.form.get('facebook_handle')
            instagram_handle = request.form.get('instagram_handle')
            tiktok_handle = request.form.get('tiktok_handle')
            snapchat_handle = request.form.get('snapchat_handle')
            
            if not accuser_name or not description_text:
                flash('Accuser Name and Description are required fields.', 'danger')
                return redirect(url_for('admin_manage'))

            # 3. Handle Accuser Picture Upload (Single File)
            accuser_picture_filename = None
            if 'accuser_picture' in request.files:
                file = request.files['accuser_picture']
                if file and allowed_file(file.filename):
                    filename = secure_filename(file.filename)
                    accuser_picture_filename = create_unique_filename(filename)
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], accuser_picture_filename))
            
            # 4. Handle Evidence Files Upload (Multiple Files)
            evidence_files = []
            if 'evidence_files' in request.files:
                files = request.files.getlist('evidence_files')
                for file in files:
                    if file and allowed_file(file.filename):
                        filename = secure_filename(file.filename)
                        unique_filename = create_unique_filename(filename)
                        file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
                        evidence_files.append(unique_filename)

            # 5. Create new Record object and save to DB
            new_record = Record(
                accuser_name=accuser_name,
                description_text=description_text,
                accuser_picture_filename=accuser_picture_filename,
                evidence_files_json=json.dumps(evidence_files),
                
                # Save social media fields
                mobile_number=mobile_number if mobile_number else None,
                x_handle=x_handle if x_handle else None,
                facebook_handle=facebook_handle if facebook_handle else None,
                instagram_handle=instagram_handle if instagram_handle else None,
                tiktok_handle=tiktok_handle if tiktok_handle else None,
                snapchat_handle=snapchat_handle if snapchat_handle else None,
                status='Pending' # New records start as Pending
            )

            db.session.add(new_record)
            db.session.commit()
            flash('New record submitted successfully and is awaiting verification.', 'success')
            return redirect(url_for('admin_manage'))
            
        except Exception as e:
            # Handle any failure (file save error, database error, etc.)
            db.session.rollback()
            # print(f"Submission Error: {e}") # Debugging line
            flash(f'An error occurred while saving the record. Please check the logs. Error: {e}', 'danger')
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
            # --- Handle Record Update ---
            
            # 1. Update basic fields
            record.accuser_name = request.form.get('accuser_name')
            record.description_text = request.form.get('description_text')
            
            # CRITICAL FIX: Update the status from the form
            record.status = request.form.get('status')
            
            # 2. Update social media fields
            record.mobile_number = request.form.get('mobile_number')
            record.x_handle = request.form.get('x_handle')
            record.facebook_handle = request.form.get('facebook_handle')
            record.instagram_handle = request.form.get('instagram_handle')
            record.tiktok_handle = request.form.get('tiktok_handle')
            record.snapchat_handle = request.form.get('snapchat_handle')
            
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
                        
            db.session.commit()
            flash('Record updated successfully!', 'success')
            return redirect(url_for('admin_edit', record_id=record_id))
            
        except Exception as e:
            db.session.rollback()
            flash(f'An error occurred during update. Error: {e}', 'danger')

    # GET request for the edit page
    return render_template('admin_edit.html', record=record)


@app.route('/admin/delete_picture/<int:record_id>', methods=['GET', 'POST'])
@login_required
def admin_delete_picture(record_id):
    """Deletes only the accuser picture associated with the record."""
    record = Record.query.get_or_404(record_id)
    
    if record.accuser_picture_filename:
        try:
            # 1. Delete file from disk
            if delete_file_from_disk(record.accuser_picture_filename):
                # 2. Clear filename in DB
                record.accuser_picture_filename = None
                db.session.commit()
                flash('Accuser Picture deleted successfully.', 'warning')
            else:
                flash('Error deleting picture file from disk.', 'danger')
        except Exception:
            db.session.rollback()
            flash('Database error during picture deletion.', 'danger')

    return redirect(url_for('admin_edit', record_id=record_id))


@app.route('/admin/delete_file/<int:record_id>/<filename>', methods=['POST'])
@login_required
def admin_delete_file(record_id, filename):
    """Deletes a single evidence file from an existing record."""
    record = Record.query.get_or_404(record_id)

    try:
        # 1. Delete single Evidence File
        if record.remove_evidence_file(filename): # Remove from JSON list
            if delete_file_from_disk(filename): # Delete from disk
                db.session.commit()
                flash(f'Evidence file "{filename}" deleted successfully.', 'warning')
            else:
                # If disk delete fails, revert the database change (though the file remains in the JSON list)
                db.session.rollback()
                flash(f'Error deleting evidence file "{filename}" from disk. Please check file permissions.', 'danger')
        else:
            flash(f'Evidence file "{filename}" not found in record data.', 'danger')
    except Exception:
        db.session.rollback()
        flash(f'Database error during evidence file deletion.', 'danger')

    return redirect(url_for('admin_edit', record_id=record_id))


@app.route('/admin/delete/<int:record_id>', methods=['POST'])
@login_required
def admin_delete(record_id):
    """Deletes a record and all its associated files."""
    record = Record.query.get_or_404(record_id)
    
    try:
        # 1. Delete Accuser Picture
        if record.accuser_picture_filename:
            delete_file_from_disk(record.accuser_picture_filename)
            
        # 2. Delete all Evidence Files
        for filename in record.get_evidence_files():
            delete_file_from_disk(filename)
            
        # 3. Delete Record from Database
        db.session.delete(record)
        db.session.commit()
        flash(f'Record #{record_id} and all associated files deleted successfully.', 'warning')
        
    except Exception as e:
        db.session.rollback()
        # print(f"Deletion Error: {e}") # Debugging line
        flash(f'Error deleting record. Please check the logs. Error: {e}', 'danger')
        
    return redirect(url_for('admin_manage'))


# ==============================================================================
# 5. SETUP AND RUN
# ==============================================================================

def setup_database_and_admin():
    """Initializes the database and creates the default admin user if one doesn't exist."""
    with app.app_context():
        db.create_all()
        
        # Check for default admin user
        if AdminUser.query.filter_by(username='admin').first() is None:
            admin_user = AdminUser(username='admin')
            # Set a default password. ALWAYS change this in production!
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
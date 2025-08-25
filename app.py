import os
import secrets
import click
from PIL import Image
from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_dance.contrib.google import make_google_blueprint, google
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from itsdangerous import URLSafeTimedSerializer
from dotenv import load_dotenv
from datetime import datetime
from functools import wraps

# .env faylından mühit dəyişənlərini yüklə
load_dotenv()

# --- FLASK TƏTBİQİNİN QURAŞDIRILMASI ---
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')
app.config['SQLALCHEMY_DATABASE_URI'] = f"sqlite:///{os.path.join(app.instance_path, 'itform.db')}"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'static/profile_pics')
app.config['POST_IMAGE_FOLDER'] = os.path.join(app.root_path, 'static/post_images')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

# Mail konfiqurasiyası
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS', 'True').lower() in ['true', 'on', '1']
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER')

# Genişlənmələrin (Extensions) başladılması
db = SQLAlchemy(app)
mail = Mail(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = "Bu səhifəyə daxil olmaq üçün zəhmət olmasa giriş edin."
login_manager.login_message_category = "danger"

serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])

# --- OAUTH 2.0 (GOOGLE GİRİŞ) QURAŞDIRILMASI ---
google_bp = make_google_blueprint(
    client_id=os.getenv('GOOGLE_OAUTH_CLIENT_ID'),
    client_secret=os.getenv('GOOGLE_OAUTH_CLIENT_SECRET'),
    scope=["openid", "https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/userinfo.profile"],
    redirect_to='google_login'
)
app.register_blueprint(google_bp, url_prefix="/login")

# --- VERİLƏNLƏR BAZASI MODELLƏRİ ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=True)
    profile_image = db.Column(db.String(120), nullable=False, default='default.jpg')
    cover_image = db.Column(db.String(120), nullable=True)
    bio = db.Column(db.String(500), nullable=True)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    is_verified = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    oauth_google_id = db.Column(db.String(100), unique=True, nullable=True)
    posts = db.relationship('Post', backref='author', lazy=True, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    content = db.Column(db.Text, nullable=False)
    image_file = db.Column(db.String(120), nullable=True)
    date_posted = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    is_public = db.Column(db.Boolean, default=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- DEKORATORLAR ---
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash("Bu səhifəyə giriş üçün icazəniz yoxdur.", "danger")
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# --- YARDIMÇI FUNKSİYALAR ---
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def save_picture(form_picture, folder='profile_pics', output_size=(150, 150)):
    random_hex = secrets.token_hex(8)
    _, f_ext = os.path.splitext(form_picture.filename)
    picture_fn = random_hex + f_ext
    picture_path = os.path.join(app.root_path, f'static/{folder}', picture_fn)
    
    i = Image.open(form_picture)
    i.thumbnail(output_size)
    i.save(picture_path)
    
    return picture_fn

def send_verification_email(user_email):
    token = serializer.dumps(user_email, salt='email-confirm')
    link = url_for('verify_email', token=token, _external=True)
    msg = Message('Hesabınızı Təsdiqləyin - ITFORM', recipients=[user_email])
    msg.html = render_template('_email_template.html', action_url=link, action_text="Hesabı Təsdiqlə")
    mail.send(msg)

# --- ƏSAS MARŞRUTLAR (ROUTES) ---
@app.route('/')
def index():
    posts = Post.query.filter_by(is_public=True).order_by(Post.date_posted.desc()).limit(2).all()
    return render_template('index.html', posts=posts)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        profile_pic = request.files.get('profile_pic')

        if len(password) < 6:
            flash('Şifrə ən az 6 simvoldan ibarət olmalıdır.', 'danger')
            return redirect(url_for('register'))
        if User.query.filter_by(email=email).first():
            flash('Bu e-poçt ünvanı artıq qeydiyyatdan keçib.', 'danger')
            return redirect(url_for('register'))
        if User.query.filter_by(username=username).first():
            flash('Bu istifadəçi adı artıq mövcuddur.', 'danger')
            return redirect(url_for('register'))

        new_user = User(full_name=full_name, username=username, email=email)
        new_user.set_password(password)
        
        if profile_pic and allowed_file(profile_pic.filename):
            picture_file = save_picture(profile_pic, folder='profile_pics', output_size=(150, 150))
            new_user.profile_image = picture_file

        db.session.add(new_user)
        db.session.commit()
        
        send_verification_email(new_user.email)
        flash('Qeydiyyat uğurla tamamlandı! Zəhmət olmasa, hesabınızı təsdiqləmək üçün e-poçtunuzu yoxlayın.', 'success')
        return redirect(url_for('login'))
        
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        remember = True if request.form.get('remember-me') else False

        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            flash('E-poçt və ya şifrə yanlışdır.', 'danger')
            return redirect(url_for('login'))
        
        if not user.is_verified:
            flash('Zəhmət olmasa, əvvəlcə hesabınızı təsdiqləyin. Təsdiq e-poçtu yenidən göndərildi.', 'warning')
            send_verification_email(user.email)
            return redirect(url_for('login'))
        
        login_user(user, remember=remember)
        flash('Uğurla daxil oldunuz!', 'success')
        return redirect(url_for('index'))

    return render_template('login.html')

@app.route('/verify-email/<token>')
def verify_email(token):
    try:
        email = serializer.loads(token, salt='email-confirm', max_age=3600)
    except:
        flash('Təsdiq linki etibarsız və ya müddəti bitmişdir.', 'danger')
        return redirect(url_for('login'))

    user = User.query.filter_by(email=email).first_or_404()
    if user.is_verified:
        flash('Hesabınız artıq təsdiqlənib.', 'info')
    else:
        user.is_verified = True
        db.session.commit()
        flash('Hesabınız uğurla təsdiqləndi! İndi daxil ola bilərsiniz.', 'success')
    return redirect(url_for('login'))

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Uğurla çıxış etdiniz.", "success")
    return redirect(url_for('index'))

@app.route('/create-post', methods=['GET', 'POST'])
@login_required
def create_post():
    if request.method == 'POST':
        title = request.form.get('title')
        content = request.form.get('content')
        image = request.files.get('image')
        
        post = Post(title=title, content=content, author=current_user)
        if image and allowed_file(image.filename):
            picture_file = save_picture(image, folder='post_images', output_size=(1200, 600))
            post.image_file = picture_file
            
        db.session.add(post)
        db.session.commit()
        flash('Məqaləniz uğurla dərc edildi!', 'success')
        return redirect(url_for('index'))
        
    return render_template('create-post.html')

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if request.method == 'POST':
        current_user.username = request.form.get('username')
        current_user.full_name = request.form.get('full_name')
        current_user.bio = request.form.get('bio')
        
        profile_pic = request.files.get('profile_pic')
        if profile_pic and allowed_file(profile_pic.filename):
            picture_file = save_picture(profile_pic, folder='profile_pics', output_size=(150, 150))
            current_user.profile_image = picture_file
            
        cover_pic = request.files.get('cover_pic')
        if cover_pic and allowed_file(cover_pic.filename):
            cover_file = save_picture(cover_pic, folder='profile_pics', output_size=(1200, 400))
            current_user.cover_image = cover_file
            
        db.session.commit()
        flash('Parametrlər uğurla yeniləndi.', 'success')
        return redirect(url_for('settings'))
        
    return render_template('settings.html')

@app.route('/profile')
@login_required
def profile():
    posts = Post.query.filter_by(author=current_user).order_by(Post.date_posted.desc()).all()
    return render_template('profile.html', posts=posts)

@app.route("/login/google/authorized")
def google_login():
    if not google.authorized:
        flash("Google ilə giriş zamanı xəta baş verdi.", "danger")
        return redirect(url_for("login"))
    
    resp = google.get("/oauth2/v2/userinfo")
    if not resp.ok:
        flash("Google ilə məlumat alınarkən xəta baş verdi.", "danger")
        return redirect(url_for("login"))
        
    user_info = resp.json()
    google_id = user_info['id']
    email = user_info['email']
    full_name = user_info.get('name', 'İstifadəçi')

    user = User.query.filter_by(oauth_google_id=google_id).first()
    if not user:
        user = User.query.filter_by(email=email).first()
        if not user:
            new_username = email.split('@')[0]
            while User.query.filter_by(username=new_username).first():
                new_username = f"{new_username}_{secrets.token_hex(2)}"
            user = User(full_name=full_name, email=email, username=new_username, oauth_google_id=google_id, is_verified=True)
            db.session.add(user)
        else:
            user.oauth_google_id = google_id
        db.session.commit()

    login_user(user)
    flash("Google ilə uğurla daxil oldunuz!", "success")
    return redirect(url_for("index"))

@app.route('/admin')
@login_required
@admin_required
def admin_panel():
    return "Admin Panelinə Xoş Gəlmisiniz!"

# DB COMMANDS
@app.cli.command("init-db")
def init_db_command():
    os.makedirs(os.path.join(app.instance_path), exist_ok=True)
    os.makedirs(os.path.join(app.root_path, 'static/profile_pics'), exist_ok=True)
    os.makedirs(os.path.join(app.root_path, 'static/post_images'), exist_ok=True)
    db.create_all()
    click.echo("Database initialized!")

@app.cli.command("seed-db")
def seed_db_command():
    if User.query.filter_by(username='admin').first():
        click.echo("Database already seeded.")
        return
        
    admin_user = User(full_name='Admin User', username='admin', email='admin@itform.com', is_verified=True, is_admin=True)
    admin_user.set_password('admin')
    db.session.add(admin_user)

    user1 = User(full_name='Rəsul Ağayev', username='resul', email='resul@example.com', is_verified=True)
    user1.set_password('123456')
    db.session.add(user1)
    
    db.session.commit()
    
    post1 = Post(title='Flask ilə Müasir Bir API Necə Qurulur?', content='Bu məqalədə Flask ilə API qurmağı öyrənəcəyik.', author=user1)
    db.session.add(post1)
    db.session.commit()
    click.echo("Database seeded with admin and test user!")

if __name__ == '__main__':
    app.run(debug=True)

import re
from flask import Flask, render_template, request, redirect, url_for, session

app = Flask(__name__, static_folder="static")
app.secret_key = "your_secret_key"

# Predefined patterns for rule-based detection
SUSPICIOUS_KEYWORDS = ["urgent", "lottery", "win", "inheritance", "account suspended", "click here", "claim prize","Act now","Apply now","Call now","Get it now","Do it today","Limited time","New customers only","Order now","Dollars","Cash","Profit","Big bucks","Fast cash","Extra cash","Get paid","Credit","Debit","Free spins","Instant payout","Guaranteed win"]
SUSPICIOUS_DOMAINS = ["@example-fraud.com", "@fakebank.com",]
LINK_PATTERN = r"http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*(),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+"

# In-memory "database" for storing users
users_db = {}

# Dashboard data
dashboard_data = {
    "total_emails_analyzed": 0,
    "fraud_emails": 0,
    "ham_emails": 0,
    "recent_alerts": []
}

# Function to detect suspicious email content
def detect_email_fraud(email_text):
    warnings = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword.lower() in email_text.lower():
            warnings.append(f"Suspicious keyword detected: '{keyword}'")

    email_pattern = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'
    found_emails = re.findall(email_pattern, email_text)
    for email in found_emails:
        if any(domain in email for domain in SUSPICIOUS_DOMAINS):
            warnings.append(f"Suspicious domain found: '{email}'")

    found_links = re.findall(LINK_PATTERN, email_text)
    if found_links:
        warnings.append(f"Suspicious links detected: {', '.join(found_links)}")

    return warnings if warnings else ["No suspicious activity detected."]

# Home page route
@app.route('/')
def home():
    if 'username' in session:
        return redirect(url_for('index'))  # Redirect logged-in users to the index page
    return render_template("home.html")  # Render the home page for guests

# Index page route
@app.route('/index')
def index():
    if 'username' not in session:
        return redirect(url_for('login'))  # Redirect logged-out users to login
    return render_template("index.html")  # Render the index page for logged-in users

# Dashboard route
@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))  # Redirect to login if not logged in
    return render_template("dashboard.html", data=dashboard_data)

# Login route
@app.route('/login', methods=["GET", "POST"])
def login():
    if 'username' in session:
        return redirect(url_for('dashboard'))  # Redirect logged-in users to the dashboard

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        
        if username in users_db and users_db[username] == password:
            session['username'] = username  # Save username in session
            return redirect(url_for('dashboard'))  # Redirect to dashboard
        else:
            return "Invalid credentials, please try again.", 401

    return render_template("login.html")  # Render login page

# Signup route
@app.route('/signup', methods=["GET", "POST"])
def signup():
    if 'username' in session:
        return redirect(url_for('dashboard'))  # Redirect logged-in users to the dashboard

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        confirm_password = request.form.get("confirm_password")

        if password != confirm_password:
            return "Passwords do not match. Please try again.", 400
        
        if username in users_db:
            return "Username already exists. Please choose a different username.", 400
        
        users_db[username] = password  # Save new user
        return redirect(url_for('login'))  # Redirect to login after signup

    return render_template("signup.html")  # Render signup page

# Logout route
@app.route('/logout')
def logout():
    session.pop('username', None)  # Clear session
    return redirect(url_for('home'))  # Redirect to home page

# Check email route
@app.route('/check', methods=["POST"])
def check_email():
    if 'username' not in session:
        return redirect(url_for('login'))  # Redirect logged-out users to login

    email_content = request.form.get("email_content")
    results = detect_email_fraud(email_content)

    dashboard_data['total_emails_analyzed'] += 1
    if any("Suspicious" in warning for warning in results):
        dashboard_data['fraud_emails'] += 1
        dashboard_data['recent_alerts'].append("Suspicious email detected.")
        prediction = "Spam mail"
    else:
        dashboard_data['ham_emails'] += 1
        dashboard_data['recent_alerts'].append("Safe email detected.")
        prediction = "Ham"
    
    if len(dashboard_data['recent_alerts']) > 5:
        dashboard_data['recent_alerts'].pop(0)

    return render_template("result.html", prediction=prediction)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
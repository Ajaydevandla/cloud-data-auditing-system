import boto3
import tkinter as tk
from tkinter import messagebox, scrolledtext, filedialog, simpledialog
import json, os, hashlib, datetime, time, base64

# ================= CONFIG =================
BASE_BUCKET = "cloud-audit-ajay-2026"
s3 = boto3.client('s3')

USER_FILE = "users.json"
HASH_DB = "hash_db.json"
LOG_FILE = "audit_log.txt"

MAX_ATTEMPTS = 3
LOCK_TIME = 30

current_user = None
attempts = 0
locked_until = 0

# ================= INIT =================
def init_files():
    if not os.path.exists(USER_FILE):
        with open(USER_FILE, "w") as f:
            json.dump({"admin": hash_pass("admin123")}, f)

    if not os.path.exists(HASH_DB):
        with open(HASH_DB, "w") as f:
            json.dump({}, f)

# ================= SECURITY =================
def hash_pass(p):
    return hashlib.sha256(p.encode()).hexdigest()

def encrypt(text):
    return base64.b64encode(text.encode()).decode()

def decrypt(text):
    return base64.b64decode(text.encode()).decode()

def log(action, detail):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.datetime.now()} | {action} | {detail}\n")

# ================= VALIDATION =================
def validate_inputs(require_content=True):
    name = file_entry.get().strip()
    content = text_area.get("1.0", tk.END).strip()

    if not name:
        messagebox.showerror("Error", "Enter File Name")
        return None, None

    if require_content and not content:
        messagebox.showerror("Error", "Enter Content")
        return None, None

    return name, content

# ================= LOGIN =================
def check_login(u, p):
    global attempts, locked_until, current_user

    if time.time() < locked_until:
        messagebox.showerror("Locked", "Try after 30 sec")
        return False

    with open(USER_FILE) as f:
        users = json.load(f)

    if u in users and users[u] == hash_pass(p):
        attempts = 0
        current_user = u
        messagebox.showinfo("Success", "Login Successful")
        return True
    else:
        attempts += 1
        if attempts >= MAX_ATTEMPTS:
            locked_until = time.time() + LOCK_TIME
            messagebox.showerror("Locked", "Too many attempts")
        else:
            messagebox.showerror("Error", f"Invalid ({attempts}/3)")
        return False

def forgot_password():
    messagebox.showinfo("Hint", "admin / admin123")

# ================= HELPERS =================
def get_buckets():
    return [b["Name"] for b in s3.list_buckets()["Buckets"]]

def select_bucket(callback):
    win = tk.Toplevel()
    win.title("Select Bucket")
    win.geometry("300x300")

    lb = tk.Listbox(win)
    lb.pack(fill="both", expand=True)

    for b in get_buckets():
        lb.insert(tk.END, b)

    def choose():
        if not lb.curselection():
            messagebox.showerror("Error", "Select bucket")
            return
        bucket = lb.get(lb.curselection()[0])
        win.destroy()
        callback(bucket)

    tk.Button(win, text="Next", command=choose).pack()

def select_file(bucket, callback):
    res = s3.list_objects_v2(Bucket=bucket)

    if "Contents" not in res:
        messagebox.showinfo("Empty", "No files")
        return

    win = tk.Toplevel()
    win.title("Select File")
    win.geometry("300x300")

    lb = tk.Listbox(win)
    lb.pack(fill="both", expand=True)

    for obj in res["Contents"]:
        lb.insert(tk.END, obj["Key"])

    def choose():
        if not lb.curselection():
            messagebox.showerror("Error", "Select file")
            return
        file = lb.get(lb.curselection()[0])
        win.destroy()
        callback(bucket, file)

    tk.Button(win, text="Next", command=choose).pack()

# ================= OPERATIONS =================

def add_file():
    name, content = validate_inputs()
    if not name: return

    s3.put_object(Bucket=BASE_BUCKET, Key=name, Body=encrypt(content))

    with open(HASH_DB) as f:
        db = json.load(f)
    db[name] = hashlib.sha256(content.encode()).hexdigest()
    with open(HASH_DB, "w") as f:
        json.dump(db, f)

    log("UPLOAD", f"{BASE_BUCKET}/{name}")
    messagebox.showinfo("Done", "Uploaded")

def update_file():
    name, content = validate_inputs()
    if not name: return

    new_bucket = f"{BASE_BUCKET}-{int(time.time())}"
    s3.create_bucket(Bucket=new_bucket)
    s3.put_object(Bucket=new_bucket, Key=name, Body=encrypt(content))

    log("UPDATE", f"{new_bucket}/{name}")
    messagebox.showinfo("Done", f"New bucket: {new_bucket}")

def delete_file():
    choice = messagebox.askyesnocancel(
        "Delete",
        "YES: Delete Bucket\nNO: Delete Files\nCancel: Exit"
    )
    if choice is None: return

    def process(bucket):
        if choice:
            if not messagebox.askyesno("Confirm", f"Delete bucket {bucket}?"):
                return

            res = s3.list_objects_v2(Bucket=bucket)
            if "Contents" in res:
                objs = [{"Key": o["Key"]} for o in res["Contents"]]
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})

            s3.delete_bucket(Bucket=bucket)
            log("DELETE_BUCKET", bucket)
            messagebox.showinfo("Done", "Bucket deleted")

        else:
            if not messagebox.askyesno("Confirm", f"Delete files in {bucket}?"):
                return

            res = s3.list_objects_v2(Bucket=bucket)
            if "Contents" in res:
                objs = [{"Key": o["Key"]} for o in res["Contents"]]
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})

            log("DELETE_FILES", bucket)
            messagebox.showinfo("Done", "Files deleted")

    select_bucket(process)

def bulk_delete():
    if not messagebox.askyesno("Confirm", "Delete ALL buckets?"):
        return

    for bucket in get_buckets():
        res = s3.list_objects_v2(Bucket=bucket)
        if "Contents" in res:
            objs = [{"Key": o["Key"]} for o in res["Contents"]]
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)

    messagebox.showinfo("Done", "All buckets deleted")

def append_file():
    name, content = validate_inputs()
    if not name: return

    try:
        obj = s3.get_object(Bucket=BASE_BUCKET, Key=name)
        old = decrypt(obj['Body'].read().decode())
        final = old + "\n" + content

        s3.put_object(Bucket=BASE_BUCKET, Key=name, Body=encrypt(final))
        log("APPEND", name)
        messagebox.showinfo("Done", "Appended")
    except:
        messagebox.showerror("Error", "File not found")

def list_files():
    select_bucket(lambda b: messagebox.showinfo(
        "Files",
        "\n".join([o["Key"] for o in s3.list_objects_v2(Bucket=b).get("Contents", [])]) or "Empty"
    ))

def download_file():
    select_bucket(lambda b: select_file(b, lambda bucket, file:
        save_download(bucket, file)
    ))

def save_download(bucket, file):
    path = filedialog.asksaveasfilename()
    if not path: return

    data = decrypt(s3.get_object(Bucket=bucket, Key=file)['Body'].read().decode())
    open(path, "w").write(data)

    log("DOWNLOAD", f"{bucket}/{file}")
    messagebox.showinfo("Done", "Downloaded")

def generate_url():
    select_bucket(lambda b: select_file(b, lambda bucket, file:
        url_process(bucket, file)
    ))

def url_process(bucket, file):
    if not messagebox.askyesno("Confirm", f"{bucket}/{file}?"):
        return

    url = s3.generate_presigned_url(
        'get_object',
        Params={'Bucket': bucket, 'Key': file},
        ExpiresIn=3600
    )

    root.clipboard_clear()
    root.clipboard_append(url)

    log("URL", f"{bucket}/{file}")
    messagebox.showinfo("Done", "URL copied")

def copy_file():
    select_bucket(lambda b: select_file(b, lambda bucket, file:
        copy_process(bucket, file)
    ))

def copy_process(bucket, file):
    new_name = simpledialog.askstring("New Name", "Enter new file name")
    if not new_name: return

    s3.copy_object(
        Bucket=bucket,
        CopySource={'Bucket': bucket, 'Key': file},
        Key=new_name
    )

    log("COPY", f"{bucket}/{file} -> {new_name}")
    messagebox.showinfo("Done", "Copied")

def verify_integrity():
    def process(bucket, file):
        obj = s3.get_object(Bucket=bucket, Key=file)
        data = decrypt(obj['Body'].read().decode())

        current = hashlib.sha256(data.encode()).hexdigest()

        with open(HASH_DB) as f:
            db = json.load(f)

        old = db.get(file)

        if old == current:
            messagebox.showinfo("Integrity", "SAFE ✅")
        else:
            messagebox.showwarning("Integrity", "MODIFIED ⚠️")

    select_bucket(lambda b: select_file(b, process))

def view_metadata():
    def process(bucket, file):
        obj = s3.head_object(Bucket=bucket, Key=file)
        meta = obj.get("Metadata", {})

        if not meta:
            messagebox.showinfo("Metadata", "No metadata")
            return

        output = "\n".join([f"{k}: {v}" for k,v in meta.items()])
        messagebox.showinfo("Metadata", output)

    select_bucket(lambda b: select_file(b, process))

def dashboard():
    buckets = get_buckets()
    total_files = 0
    total_size = 0
    output = ""

    for bucket in buckets:
        res = s3.list_objects_v2(Bucket=bucket)
        count = 0
        size = 0

        if "Contents" in res:
            for obj in res["Contents"]:
                count += 1
                size += obj["Size"]

        total_files += count
        total_size += size

        output += f"\n📦 {bucket}\nFiles: {count} | Size: {round(size/1024,2)} KB\n"

    output += f"\nTOTAL FILES: {total_files}"
    output += f"\nTOTAL SIZE: {round(total_size/1024,2)} KB"

    messagebox.showinfo("Dashboard", output)

def enable_versioning():
    s3.put_bucket_versioning(
        Bucket=BASE_BUCKET,
        VersioningConfiguration={"Status": "Enabled"}
    )
    messagebox.showinfo("Done", "Versioning Enabled")

def upload_metadata():
    name, content = validate_inputs()
    if not name: return

    s3.put_object(
        Bucket=BASE_BUCKET,
        Key=name,
        Body=encrypt(content),
        Metadata={
            "project": "audit",
            "user": current_user,
            "time": str(datetime.datetime.now())
        }
    )
    messagebox.showinfo("Done", "Metadata Uploaded")

def make_public():
    name, _ = validate_inputs(False)
    if not name: return

    s3.put_object_acl(Bucket=BASE_BUCKET, Key=name, ACL='public-read')
    messagebox.showinfo("Done", "Public Enabled")

# ================= LOGOUT =================
def confirm_logout(root):
    pwd = simpledialog.askstring("Logout", "Enter password", show="*")

    with open(USER_FILE) as f:
        users = json.load(f)

    if current_user in users and users[current_user] == hash_pass(pwd):
        messagebox.showinfo("Logout", "Logged out")
        root.destroy()
        os.system("python " + __file__)
    else:
        messagebox.showerror("Error", "Wrong password")

# ================= GUI =================
def center(win, w, h):
    x = (win.winfo_screenwidth()//2)-(w//2)
    y = (win.winfo_screenheight()//2)-(h//2)
    win.geometry(f"{w}x{h}+{x}+{y}")

def open_main():
    global file_entry, text_area, root
    root = tk.Tk()
    root.title("Cloud Data Auditing System")
    center(root, 500, 700)

    tk.Label(root, text="Cloud Data Auditing System", font=("Arial",16)).pack()

    tk.Label(root, text="File Name").pack()
    file_entry = tk.Entry(root, width=40)
    file_entry.pack()

    tk.Label(root, text="Content").pack()
    text_area = scrolledtext.ScrolledText(root, height=8, width=45)
    text_area.pack()

    frame = tk.Frame(root)
    frame.pack()

    buttons = [
        ("Add File", add_file), ("Update File", update_file),
        ("Delete File", delete_file), ("Append File", append_file),
        ("List Files", list_files), ("Download File", download_file),
        ("Verify Integrity", verify_integrity), ("Enable Versioning", enable_versioning),
        ("Upload Metadata", upload_metadata), ("Make Public", make_public),
        ("Generate URL", generate_url), ("Copy File", copy_file),
        ("Bulk Delete", bulk_delete), ("View Logs", lambda: messagebox.showinfo("Logs", open(LOG_FILE).read() if os.path.exists(LOG_FILE) else "No logs")),
        ("Dashboard", dashboard), ("View Metadata", view_metadata)
    ]

    for t,f in buttons:
        tk.Button(frame, text=t, width=30, command=f).pack(pady=2)

    tk.Button(root, text="Logout", bg="orange",
              command=lambda: confirm_logout(root)).pack(pady=10)

    root.mainloop()

# ================= LOGIN =================
init_files()

login_win = tk.Tk()
login_win.title("Login")
center(login_win, 300, 220)

tk.Label(login_win, text="Username").pack()
user_entry = tk.Entry(login_win)
user_entry.pack()

tk.Label(login_win, text="Password").pack()
pass_entry = tk.Entry(login_win, show="*")
pass_entry.pack()

def login():
    if check_login(user_entry.get(), pass_entry.get()):
        login_win.destroy()
        open_main()

tk.Button(login_win, text="Login", command=login).pack(pady=5)
tk.Button(login_win, text="Forgot Password", command=forgot_password).pack()

login_win.mainloop()
from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy

from flask_security import (
    Security,
    SQLAlchemyUserDatastore,
    auth_required,
    roles_required,
    current_user,
    hash_password,
)

from flask_security.models import fsqla_v3 as fsqla
from sqlalchemy import text

app = Flask(__name__)

# =========================
# 基本設定
# =========================

app.config["DEBUG"] = True

# 開發用密鑰，正式環境不能這樣寫死
app.config["SECRET_KEY"] = "dev-secret-key"
app.config["SECURITY_PASSWORD_SALT"] = "dev-password-salt"

# MySQL 連線設定
# 注意：Flask 跑在本機，所以連 127.0.0.1:3307
app.config["SQLALCHEMY_DATABASE_URI"] = (
    "mysql+pymysql://security_user:security_pass@127.0.0.1:3307/security_db"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# 啟用註冊功能
app.config["SECURITY_REGISTERABLE"] = True

# 啟用登入追蹤功能
app.config["SECURITY_TRACKABLE"] = True

# 不做 Email 確認
app.config["SECURITY_CONFIRMABLE"] = False
app.config["SECURITY_SEND_REGISTER_EMAIL"] = False

# 讓 API 錯誤比較直接
app.config["SECURITY_RETURN_GENERIC_RESPONSES"] = False

# 開發階段先關閉 CSRF，方便 Postman 測試
app.config["SECURITY_CSRF_PROTECT_MECHANISMS"] = []
app.config["WTF_CSRF_ENABLED"] = False


# =========================
# 建立 DB
# =========================

db = SQLAlchemy(app)

# Flask-Security-Too SQLAlchemy Model 設定
fsqla.FsModels.set_db_info(db)


# =========================
# 資料表 Model
# =========================


class Role(db.Model, fsqla.FsRoleMixin):
    pass


class User(db.Model, fsqla.FsUserMixin):
    # pass
    nickname = db.Column(db.String(50), nullable=True)


# 建立 User / Role 操作物件
user_datastore = SQLAlchemyUserDatastore(db, User, Role)

# 啟用 Flask-Security-Too
security = Security(app, user_datastore)


# =========================
# 初始化資料庫
# =========================


@app.cli.command("init-db")
def init_db():
    db.drop_all()
    db.create_all()

    # 建立角色
    user_datastore.find_or_create_role(name="user", description="一般會員")

    user_datastore.find_or_create_role(name="admin", description="管理員")

    # 建立一般會員
    if not user_datastore.find_user(email="user@test.com"):
        user_datastore.create_user(
            email="user@test.com",
            password=hash_password("123456"),
            roles=["user"],
        )

    # 建立管理員
    if not user_datastore.find_user(email="admin@test.com"):
        user_datastore.create_user(
            email="admin@test.com",
            password=hash_password("123456"),
            roles=["admin"],
        )

    db.session.commit()

    print("資料庫初始化完成")
    print("一般會員：user@test.com / 123456")
    print("管理員：admin@test.com / 123456")


# =========================
# 首頁測試
# =========================


@app.route("/")
def index():
    return jsonify({"message": "Flask-Security-Too API is running"})


# =========================
# 測試 MySQL 連線
# =========================


@app.route("/db-test")
def db_test():
    result = db.session.execute(text("SELECT DATABASE() AS db_name"))
    row = result.mappings().first()

    return jsonify({"status": "success", "database": row["db_name"]})


# =========================
# 需要登入的 API
# =========================


@app.route("/profile")
@auth_required("token", "session")
def profile():
    return jsonify(
        {
            "id": current_user.id,
            "email": current_user.email,
            "active": current_user.active,
            "roles": [role.name for role in current_user.roles],
        }
    )


# =========================
# 只有 admin 可以使用的 API
# =========================


@app.route("/admin/users")
@auth_required("token", "session")
@roles_required("admin")
def admin_users():
    users = User.query.all()

    data = []

    for user in users:
        data.append(
            {
                "id": user.id,
                "email": user.email,
                "active": user.active,
                "roles": [role.name for role in user.roles],
            }
        )

    return jsonify({"total": len(data), "users": data})


if __name__ == "__main__":
    app.run(debug=True)

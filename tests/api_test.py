import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from jose import jwt
from main import app, SECRET_KEY, ALGORITHM, create_token

client = TestClient(app)


def test_login_success():
    response = client.post(
        "/login",
        data={"username": "Петя", "password": "12345"}
    )
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_login_wrong_username():
    response = client.post(
        "/login",
        data={"username": "Неизвестный", "password": "12345"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Неверный логин или пароль"


def test_login_wrong_password():
    response = client.post(
        "/login",
        data={"username": "Петя", "password": "неверный"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Неверный логин или пароль"


def test_get_my_data_correct_token():
    token = create_token("Петя")
    response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "Петя"
    assert data["salary"] == "50000"
    assert data["last_updated"] == "2025-12-12"


def test_get_my_data_missing_token():
    response = client.get("/me")
    assert response.status_code == 401
    assert response.json()["detail"] == "Неверный токен"


def test_get_my_data_fake_token():
    token = jwt.encode({"sub": "Петя", "exp": datetime.now() + timedelta(minutes=15)},
                       "неправильный-секрет", algorithm=ALGORITHM)
    response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Неверный токен"


def test_get_my_data_time_out_token():
    expire = datetime.now(timezone.utc) - timedelta(minutes=1)
    payload = {"sub": "Петя", "exp": expire}
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    response = client.get(
        "/me",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Токен просрочен"


def test_get_my_data_user_not_found():
    token = create_token("Неизвестный")
    response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Пользователь не найден"


def test_login_missing_password():
    response = client.post("/login", data={"username": "Петя"})
    assert response.status_code == 422


def test_login_missing_username():
    response = client.post("/login", data={"password": "12345"})
    assert response.status_code == 422

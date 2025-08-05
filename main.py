from datetime import timedelta, datetime
import uvicorn
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from jose import ExpiredSignatureError, JWTError
from jose import jwt
from pydantic import BaseModel

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login", auto_error=False)
app = FastAPI(title="Salary API", description="API для просмотра зарплаты")


class UserLogin(BaseModel):
    username: str
    password: str


employers = {
    'Петя': {
        'username': 'Петя',
        'password': '12345',
        'salary': '50000',
        'date_update_salary': '2025-12-12'
    },

    'Маша': {
        'username': 'Маша',
        'password': '67890',
        'salary': '55000',
        'date_update_salary': '2025-09-01'
    }

}
SECRET_KEY = "SECRET_KEY"
ALGORITHM = "HS256"


@app.post('/login', summary='Авторизация', tags=['Получение токена'])
def login(creds: OAuth2PasswordRequestForm = Depends()):
    data_username = creds.username
    data_password = creds.password
    user = employers.get(data_username)
    if not user:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    if data_password != user['password']:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    token = create_token(user['username'])
    return {"access_token": token}


@app.get("/me", summary='Получить информацию по повышению и будущей зарплате', tags=['Получение сокрытой информации'])
def get_my_data(token: str = Depends(oauth2_scheme)):
    if not token:
        raise HTTPException(status_code=401, detail="Неверный токен")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        user = employers.get(username)
        if not user:
            raise HTTPException(status_code=401, detail="Пользователь не найден")
        return {
            "username": user["username"],
            "salary": user["salary"],
            "last_updated": user["date_update_salary"]
        }
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Токен просрочен")
    except JWTError:
        raise HTTPException(status_code=401, detail="Неверный токен")


def create_token(username: str):
    expire = datetime.now() + timedelta(minutes=15)
    payload = {
        "sub": username,
        "exp": expire
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token


if __name__ == '__main__':
    uvicorn.run('main:app', port=8002)

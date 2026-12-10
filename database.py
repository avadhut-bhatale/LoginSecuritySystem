import mysql.connector

def get_db_connection():
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="your_mysql_password",  # <-- Replace with your MySQL password
        database="login_security"
    )
    return connection

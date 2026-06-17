import os
from sqlalchemy import create_engine, Column, Integer, String, DateTime, BigInteger, Index, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

Base = declarative_base()

SCHEMA = os.getenv('DB_SCHEMA', 'logs_schema')

class User(Base):
    __tablename__ = 'users'
    __table_args__ = {'schema': SCHEMA}
    id = Column(Integer, primary_key=True)
    username = Column(String(50), unique=True, nullable=False)
    password_hash = Column(String(128), nullable=False)

class Log(Base):
    __tablename__ = 'logs'
    __table_args__ = (
        Index('idx_ip_date', 'ip', 'date'),
        {'schema': SCHEMA}
    )
    id = Column(Integer, primary_key=True)
    ip = Column(String(45))
    date = Column(DateTime, index=True)
    method = Column(String(10))
    url = Column(String(500))
    protocol = Column(String(20))
    status = Column(Integer)
    size = Column(BigInteger)
    referer = Column(String(500))
    user_agent = Column(String(500))
    source_file = Column(String(200))

class ProcessedFile(Base):
    __tablename__ = 'processed_files'
    __table_args__ = {'schema': SCHEMA}
    id = Column(Integer, primary_key=True)
    filename = Column(String(200), unique=True)
    processed_at = Column(DateTime, default=datetime.utcnow)

DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///logs.db')
engine = create_engine(DATABASE_URL)
Session = sessionmaker(bind=engine)

def init_db():
    with engine.connect() as conn:
        conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))
        conn.commit()
    Base.metadata.create_all(engine)

def get_session():
    return Session()
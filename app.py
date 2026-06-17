import os
import re
import hashlib
import threading
import logging
from datetime import datetime
from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from sqlalchemy import func
from dotenv import load_dotenv
from apscheduler.schedulers.background import BackgroundScheduler
from models import get_session, User, Log, ProcessedFile, init_db

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev-key')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

parse_status = {
    'running': False,
    'total_files': 0,
    'processed_files': 0,
    'current_file': '',
    'total_lines': 0,
    'processed_lines': 0,
    'file_size': 0,
    'error': None
}
status_lock = threading.Lock()

init_db()
session_db = get_session()
if not session_db.query(User).filter_by(username='admin').first():
    admin = User(username='admin', password_hash=hashlib.sha256('admin123'.encode()).hexdigest())
    session_db.add(admin)
    session_db.commit()
    logger.info("создан юзер admin / admin123")
session_db.close()

def hash_password(pwd):
    return hashlib.sha256(pwd.encode()).hexdigest()

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def parse_log_line(line):
    pattern = re.compile(
        r'^(\S+) (\S+) (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) "([^"]*)" "([^"]*)"$'
    )
    m = pattern.match(line)
    if not m:
        return None
    ip, ident, user, date_str, request_str, status, size, referer, ua = m.groups()
    try:
        dt = datetime.strptime(date_str, '%d/%b/%Y:%H:%M:%S %z')
    except ValueError:
        return None
    parts = request_str.split()
    if len(parts) == 3:
        method, url, protocol = parts
    else:
        method, url, protocol = '-', '-', '-'
    size = int(size) if size != '-' else 0
    return {
        'ip': ip,
        'date': dt,
        'method': method,
        'url': url,
        'protocol': protocol,
        'status': int(status),
        'size': size,
        'referer': referer if referer != '-' else '',
        'user_agent': ua if ua != '-' else ''
    }

def parse_log_file(filepath, source_file):
    global parse_status
    total = 0
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            total = sum(1 for _ in f)
    except Exception as e:
        with status_lock:
            parse_status['error'] = f"Ошибка чтения файла {source_file}: {e}"
        return

    with status_lock:
        parse_status['total_lines'] = total
        parse_status['processed_lines'] = 0
        parse_status['current_file'] = source_file
        parse_status['file_size'] = os.path.getsize(filepath)

    sess = get_session()
    count = 0
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                data = parse_log_line(line)
                if data:
                    log = Log(
                        ip=data['ip'],
                        date=data['date'],
                        method=data['method'],
                        url=data['url'],
                        protocol=data['protocol'],
                        status=data['status'],
                        size=data['size'],
                        referer=data['referer'],
                        user_agent=data['user_agent'],
                        source_file=source_file
                    )
                    sess.add(log)
                    count += 1
                    if count % 100 == 0:
                        sess.commit()
                with status_lock:
                    parse_status['processed_lines'] += 1
        sess.commit()
        pf = ProcessedFile(filename=source_file, processed_at=datetime.utcnow())
        sess.merge(pf)
        sess.commit()
        logger.info(f"Файл {source_file} обработан, добавлено {count} записей")
    except Exception as e:
        with status_lock:
            parse_status['error'] = f"Ошибка при обработке {source_file}: {e}"
        sess.rollback()
        logger.error(f"Ошибка в parse_log_file: {e}")
    finally:
        sess.close()

def parse_logs():
    global parse_status
    with status_lock:
        if parse_status['running']:
            return
        parse_status['running'] = True
        parse_status['error'] = None
        parse_status['processed_files'] = 0
        parse_status['total_files'] = 0

    try:
        log_dir = os.getenv('LOG_DIR', './logs')
        mask = os.getenv('LOG_MASK', 'access*.log')

        if not os.path.isdir(log_dir):
            raise FileNotFoundError(f"Директория {log_dir} не существует")

        import glob
        files = glob.glob(os.path.join(log_dir, mask))
        files = [f for f in files if os.path.isfile(f)]
        if not files:
            logger.info("Нет файлов для обработки")
            with status_lock:
                parse_status['running'] = False
            return

        with status_lock:
            parse_status['total_files'] = len(files)

        sess = get_session()
        processed = set(p.filename for p in sess.query(ProcessedFile.filename).all())
        sess.close()

        for filepath in files:
            filename = os.path.basename(filepath)
            if filename in processed:
                logger.debug(f"Файл {filename} уже обработан, пропускаем")
                continue
            with status_lock:
                parse_status['current_file'] = filename
            parse_log_file(filepath, filename)
            with status_lock:
                parse_status['processed_files'] += 1
                if parse_status['error']:
                    logger.error(f"Остановка из-за ошибки: {parse_status['error']}")
                    break

    except Exception as e:
        error_msg = f"Критическая ошибка в parse_logs: {e}"
        logger.error(error_msg)
        with status_lock:
            parse_status['error'] = error_msg
    finally:
        with status_lock:
            parse_status['running'] = False
            parse_status['current_file'] = ''

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        sess = get_session()
        user = sess.query(User).filter_by(username=username).first()
        sess.close()
        if user and user.password_hash == hash_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            return redirect(url_for('index'))
        return 'Неверные учетные данные', 401
    return '''
        <form method="post">
            <input name="username" placeholder="Логин"><br>
            <input name="password" type="password" placeholder="Пароль"><br>
            <button type="submit">Войти</button>
        </form>
    '''

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    return render_template('index.html', username=session.get('username'))

@app.route('/api/logs', methods=['GET'])
@login_required
def api_logs():
    start = request.args.get('start')
    end = request.args.get('end')
    ip = request.args.get('ip')
    url = request.args.get('url')
    group_by = request.args.get('group_by')
    sess = get_session()
    query = sess.query(Log)
    if start:
        try:
            start_dt = datetime.fromisoformat(start)
            query = query.filter(Log.date >= start_dt)
        except ValueError:
            pass
    if end:
        try:
            end_dt = datetime.fromisoformat(end)
            query = query.filter(Log.date <= end_dt)
        except ValueError:
            pass
    if ip:
        query = query.filter(Log.ip.ilike(f'%{ip}%'))
    if url:
        query = query.filter(Log.url.ilike(f'%{url}%'))

    if group_by == 'ip':
        results = query.with_entities(
            Log.ip,
            func.count(Log.id).label('count'),
            func.sum(Log.size).label('total_size')
        ).group_by(Log.ip).all()
        data = [{'ip': r[0], 'count': r[1], 'total_size': r[2]} for r in results]
    elif group_by == 'date':
        results = query.with_entities(
            func.date(Log.date).label('date'),
            func.count(Log.id).label('count'),
            func.sum(Log.size).label('total_size')
        ).group_by(func.date(Log.date)).order_by(func.date(Log.date)).all()
        data = [{'date': str(r[0]), 'count': r[1], 'total_size': r[2]} for r in results]
    else:
        results = query.order_by(Log.date.desc()).limit(1000).all()
        data = [{
            'ip': r.ip, 'date': r.date.isoformat(), 'method': r.method,
            'url': r.url, 'status': r.status, 'size': r.size,
            'referer': r.referer, 'user_agent': r.user_agent
        } for r in results]
    sess.close()
    return jsonify(data)

@app.route('/api/urls', methods=['GET'])
@login_required
def api_urls():
    keyword = request.args.get('keyword', '')
    sess = get_session()
    q = sess.query(Log.url).distinct()
    if keyword:
        q = q.filter(Log.url.ilike(f'%{keyword}%'))
    urls = [r[0] for r in q.all()]
    sess.close()
    return jsonify(urls)

@app.route('/api/files', methods=['GET'])
@login_required
def api_files():
    sess = get_session()
    files = sess.query(ProcessedFile).order_by(ProcessedFile.processed_at.desc()).all()
    sess.close()
    return jsonify([{'filename': f.filename, 'processed_at': f.processed_at.isoformat()} for f in files])

@app.route('/api/content/<filename>', methods=['GET'])
@login_required
def api_content(filename):
    start = request.args.get('start')
    end = request.args.get('end')
    ip = request.args.get('ip')
    sess = get_session()
    query = sess.query(Log).filter(Log.source_file == filename)
    if start:
        try:
            start_dt = datetime.fromisoformat(start)
            query = query.filter(Log.date >= start_dt)
        except ValueError:
            pass
    if end:
        try:
            end_dt = datetime.fromisoformat(end)
            query = query.filter(Log.date <= end_dt)
        except ValueError:
            pass
    if ip:
        query = query.filter(Log.ip.ilike(f'%{ip}%'))
    results = query.order_by(Log.date.desc()).limit(1000).all()
    sess.close()
    data = [{
        'ip': r.ip, 'date': r.date.isoformat(), 'method': r.method,
        'url': r.url, 'status': r.status, 'size': r.size,
        'referer': r.referer, 'user_agent': r.user_agent
    } for r in results]
    return jsonify(data)

@app.route('/api/parse', methods=['POST'])
@login_required
def api_parse():
    with status_lock:
        if parse_status['running']:
            return jsonify({'status': 'already running'}), 400
    threading.Thread(target=parse_logs, daemon=True).start()
    return jsonify({'status': 'started'})

@app.route('/api/status', methods=['GET'])
@login_required
def api_status():
    with status_lock:
        return jsonify({
            'running': parse_status['running'],
            'total_files': parse_status['total_files'],
            'processed_files': parse_status['processed_files'],
            'current_file': parse_status['current_file'],
            'total_lines': parse_status['total_lines'],
            'processed_lines': parse_status['processed_lines'],
            'file_size': parse_status['file_size'],
            'error': parse_status['error']
        })

scheduler = BackgroundScheduler()
interval = int(os.getenv('SCHEDULE_INTERVAL', '60'))
scheduler.add_job(parse_logs, 'interval', minutes=interval, id='parse_job')
scheduler.start()
logger.info(f"Планировщик запущен, интервал {interval} мин.")

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
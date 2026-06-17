import os, sys, argparse
from datetime import datetime
from sqlalchemy import func
from models import get_session, Log, init_db
from tabulate import tabulate

init_db()


def main():
    parser = argparse.ArgumentParser(description='Просмотр логов')
    parser.add_argument('--ip', help='Фильтр по IP (частичное совпадение)')
    parser.add_argument('--start', help='Начальная дата (ISO, например 2024-01-01)')
    parser.add_argument('--end', help='Конечная дата (ISO)')
    parser.add_argument('--url', help='Фильтр по URL (частичное совпадение)')
    parser.add_argument('--group-by', choices=['ip', 'date'], help='Группировка по IP или дате')
    parser.add_argument('--limit', type=int, default=100, help='Максимум записей')
    args = parser.parse_args()

    sess = get_session()
    query = sess.query(Log)
    if args.ip:
        query = query.filter(Log.ip.ilike(f'%{args.ip}%'))
    if args.start:
        try:
            start_dt = datetime.fromisoformat(args.start)
            query = query.filter(Log.date >= start_dt)
        except:
            pass
    if args.end:
        try:
            end_dt = datetime.fromisoformat(args.end)
            query = query.filter(Log.date <= end_dt)
        except:
            pass
    if args.url:
        query = query.filter(Log.url.ilike(f'%{args.url}%'))

    if args.group_by == 'ip':
        results = query.with_entities(
            Log.ip,
            func.count(Log.id).label('count'),
            func.sum(Log.size).label('total_size')
        ).group_by(Log.ip).all()
        print(tabulate(results, headers=['IP', 'Count', 'Total Size']))
    elif args.group_by == 'date':
        results = query.with_entities(
            func.date(Log.date).label('date'),
            func.count(Log.id).label('count'),
            func.sum(Log.size).label('total_size')
        ).group_by(func.date(Log.date)).order_by(func.date(Log.date)).all()
        print(tabulate(results, headers=['Date', 'Count', 'Total Size']))
    else:
        results = query.order_by(Log.date.desc()).limit(args.limit).all()
        data = [[r.ip, r.date, r.method, r.url[:50], r.status, r.size] for r in results]
        print(tabulate(data, headers=['IP', 'Date', 'Method', 'URL', 'Status', 'Size']))
    sess.close()


if __name__ == '__main__':
    main()
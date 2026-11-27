from __future__ import annotations

from datetime import date
from decimal import Decimal


def cost_summary(start: str, end: str) -> dict:
    """Summarize monthly unblended costs from start (inclusive) to end (exclusive)."""
    import boto3

    for name, value in [('start', start), ('end', end)]:
        try:
            canonical = date.fromisoformat(value).isoformat()
        except (TypeError, ValueError):
            canonical = None
        if canonical is None or value != canonical:
            raise ValueError(f'{name} must be a valid YYYY-MM-DD date')
    if start >= end:
        raise ValueError('start must precede the exclusive end date')

    client = boto3.client('ce', region_name='us-east-1')
    params = {'TimePeriod': {'Start': start, 'End': end}, 'Granularity': 'MONTHLY',
              'Metrics': ['UnblendedCost']}
    periods = []
    total = Decimal(0)
    unit = None
    while True:
        page = client.get_cost_and_usage(**params)
        for row in page['ResultsByTime']:
            metric = row['Total']['UnblendedCost']
            unit = metric['Unit']
            total += Decimal(metric['Amount'])
            periods.append({'start': row['TimePeriod']['Start'], 'end': row['TimePeriod']['End'],
                            'amount': metric['Amount'], 'estimated': row['Estimated']})
        if not page.get('NextPageToken'):
            break
        params['NextPageToken'] = page['NextPageToken']
    return {'start': start, 'end': end, 'metric': 'UnblendedCost', 'total': format(total, 'f'),
            'unit': unit, 'periods': periods}

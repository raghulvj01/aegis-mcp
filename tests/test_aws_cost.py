import unittest
from unittest.mock import patch


class CostSummaryTests(unittest.TestCase):
    @patch('boto3.client')
    def test_summarizes_monthly_unblended_cost_without_float_rounding(self, client):
        from tools.aws.cost import cost_summary

        def month(start, end, amount, estimated):
            return {'TimePeriod': {'Start': start, 'End': end}, 'Estimated': estimated,
                    'Total': {'UnblendedCost': {'Amount': amount, 'Unit': 'USD'}}}

        query = client.return_value.get_cost_and_usage
        query.side_effect = [
            {'ResultsByTime': [month('2025-01-01', '2025-02-01', '0.10', False)], 'NextPageToken': 'next'},
            {'ResultsByTime': [month('2025-02-01', '2025-03-01', '0.20', True)]},
        ]
        result = cost_summary('2025-01-01', '2025-03-01')
        args = dict(TimePeriod={'Start': '2025-01-01', 'End': '2025-03-01'},
                    Granularity='MONTHLY', Metrics=['UnblendedCost'])
        self.assertEqual([c.kwargs for c in query.call_args_list], [args, dict(args, NextPageToken='next')])
        self.assertEqual(result['total'], '0.30')
        self.assertEqual(result['unit'], 'USD')
        self.assertEqual([p['estimated'] for p in result['periods']], [False, True])

    @patch('boto3.client')
    def test_rejects_invalid_ranges_before_client_creation(self, client):
        from tools.aws.cost import cost_summary

        client.return_value.get_cost_and_usage.return_value = {'ResultsByTime': []}
        for start, end in [('2025-01-01', '2025-01-01'), ('2025-02-01', '2025-01-01'),
                           ('20250201', '2025-03-01'), ('2025-02-30', '2025-03-01'),
                           ('2025-02-01', 'bad'), (None, '2025-03-01')]:
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                cost_summary(start, end)
        client.assert_not_called()

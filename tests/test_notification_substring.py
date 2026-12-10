import asyncio

import pytest

import checkin
from utils.config import AccountConfig


def test_short_account_name_not_shadowed_by_substring(monkeypatch):
	"""回归：账号名 "mi" 是 "huan666-mi" 的子串时，mi 的成功明细不得被防重检查误跳过。"""
	accounts = [
		AccountConfig(cookies=None, name='huan666-mi', provider='legacy'),
		AccountConfig(cookies=None, name='mi', provider='legacy'),
	]
	monkeypatch.setattr(checkin, 'load_accounts_config', lambda: accounts)
	monkeypatch.delenv('PROVIDERS', raising=False)
	monkeypatch.delenv('CHECKIN_PROXY_URL', raising=False)

	async def fake_check_in_account(account, index, app_config):
		if account.name == 'huan666-mi':
			return False, None, None
		before = {'success': True, 'quota': 100, 'used_quota': 0, 'display': 'balance before'}
		after = {'success': True, 'quota': 200, 'used_quota': 0, 'display': 'balance after'}
		return True, before, after

	monkeypatch.setattr(checkin, 'check_in_account', fake_check_in_account)
	monkeypatch.setattr(checkin, 'load_balance_hash', lambda: None)
	monkeypatch.setattr(checkin, 'save_balance_hash', lambda value: None)

	sent = []
	monkeypatch.setattr(checkin.notify, 'push_message', lambda title, content, msg_type=None: sent.append(content))

	with pytest.raises(SystemExit) as exc_info:
		asyncio.run(checkin.main())
	assert exc_info.value.code == 0

	assert len(sent) == 1
	content = sent[0]
	assert '【huan666-mi】 [FAIL]' in content
	assert '【mi】 💵 当前余额:' in content
	assert '【huan666-mi】 💵 当前余额:' not in content


def test_new_api_checkin_uses_compact_notification_format(monkeypatch):
	"""验证 New API 签到成功后使用紧凑单行中文通知格式并换算奖励金额。"""
	from utils.newapi import CheckinResult

	accounts = [AccountConfig(cookies=None, name='liuga', provider='anyrouter', token='pat_test')]
	monkeypatch.setattr(checkin, 'load_accounts_config', lambda: accounts)
	monkeypatch.delenv('PROVIDERS', raising=False)
	monkeypatch.delenv('CHECKIN_PROXY_URL', raising=False)

	async def fake_check_in_account(account, index, app_config):
		before = {'success': True, 'quota': 4482.32, 'used_quota': 1017.68, 'display': 'before'}
		after = {
			'success': True,
			'quota': 4507.32,
			'used_quota': 1017.68,
			'display': ':money: Current balance: $4507.32, Used: $1017.68',
			'new_api_checkin': CheckinResult(
				'awarded', '2026-12-10 签到成功，获得 12500000 额度', quota_awarded=12500000
			),
		}
		return True, before, after

	monkeypatch.setattr(checkin, 'check_in_account', fake_check_in_account)
	monkeypatch.setattr(checkin, 'load_balance_hash', lambda: None)
	monkeypatch.setattr(checkin, 'save_balance_hash', lambda value: None)

	sent = []
	monkeypatch.setattr(
		checkin.notify, 'push_message', lambda title, content, msg_type=None: sent.append((title, content))
	)

	with pytest.raises(SystemExit) as exc_info:
		asyncio.run(checkin.main())
	assert exc_info.value.code == 0

	assert sent == [('AnyRouter签到', '【liuga】 💵 当前余额: $4507.32 🎁 签到获得: +$25.00')]

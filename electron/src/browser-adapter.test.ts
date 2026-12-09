import assert from 'node:assert/strict';
import test from 'node:test';
import {
    checkBrowserScope,
    planBrowserRequest,
    redactBrowserText,
    sanitizeBrowserHeaders,
    sanitizeBrowserUrl,
    type BrowserRequest,
} from './browser-adapter';

function request(): BrowserRequest {
    return {
        command: 'browser',
        action: 'navigate',
        url: 'https://app.example.test/login?token=plain-text',
        authorization: {
            authorized: true,
            scope: ['example.test'],
            capabilities: ['browser-read'],
        },
        dry_run: true,
    };
}

test('browser scope is explicit and boundary aware', () => {
    assert.doesNotThrow(() => checkBrowserScope('https://app.example.test/', ['example.test']));
    assert.throws(() => checkBrowserScope('https://example.test.invalid/', ['example.test']));
    assert.throws(() => checkBrowserScope('https://example.test/', []));
});

test('dry run plans without rendering fill values', () => {
    const fill = request();
    fill.action = 'fill';
    fill.selector = '#password';
    fill.value = 'do-not-render-this';
    fill.execution_profile = 'controlled-validation';
    fill.authorization.capabilities = ['browser-interact'];
    fill.authorization.lab_authorized = true;
    const plan = JSON.stringify(planBrowserRequest(fill));
    assert.match(plan, /dry_run/);
    assert.doesNotMatch(plan, /do-not-render-this/);
});

test('HAR sanitizers redact credentials', () => {
    assert.doesNotMatch(
        sanitizeBrowserUrl('https://example.test/?api_key=secret&name=ok'),
        /secret/,
    );
    const headers = sanitizeBrowserHeaders({
        Authorization: 'Bearer abc',
        Cookie: 'session=secret',
        Accept: 'text/html',
    });
    assert.equal(headers.Authorization, '[REDACTED]');
    assert.equal(headers.Cookie, '[REDACTED]');
    assert.equal(headers.Accept, 'text/html');
    assert.doesNotMatch(redactBrowserText('password="plain" token=xyz', 'plain'), /plain|xyz/);
});

test('interactive browser actions require controlled authorization', () => {
    const click = request();
    click.action = 'click';
    click.selector = '#submit';
    click.authorization.capabilities = ['browser-interact'];
    assert.throws(() => planBrowserRequest(click), /controlled authorization/);
});

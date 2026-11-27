const test = require('node:test')
const assert = require('node:assert/strict')
const axios = require('axios')

process.env.API_KEY = process.env.API_KEY || 'test-api-key'

const TokenManager = require('../src/utils/token-manager.js')
const { buildRequestHeaders, getQwenWebVersion } = require('../src/utils/header-profile.js')
const { getAccountCliState } = require('../src/utils/cli-support.js')
const config = require('../src/config/index.js')

const makeJwt = (payload) => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.signature`
}

test('TokenManager.loginSession posts to auth.qwen.ai v2 with timezone & Version and returns dual tokens', async () => {
  const originalPost = axios.post
  const captured = []
  const now = Math.floor(Date.now() / 1000)
  const accessToken = makeJwt({ id: 'u1', type: 'access_token', iat: now, exp: now + 900 })
  const refreshToken = makeJwt({ id: 'u1', jti: 'j1', type: 'refresh_token', iat: now, exp: now + 2592000 })

  axios.post = async (url, body, reqConfig) => {
    captured.push({ url, body, headers: reqConfig?.headers || {} })
    return {
      status: 200,
      headers: {},
      data: {
        success: true,
        data: {
          access_token: accessToken,
          refresh_token: refreshToken
        }
      }
    }
  }

  try {
    const tm = new TokenManager()
    const session = await tm.loginSession('demo@example.com', 'secret123', { email: 'demo@example.com' })
    assert.ok(session)
    assert.equal(session.token, accessToken)
    assert.equal(session.expires, now + 900)
    assert.equal(session.refreshToken, refreshToken)
    assert.equal(session.refreshExpires, now + 2592000)

    assert.equal(captured.length, 1)
    assert.equal(captured[0].url, 'https://auth.qwen.ai/api/v2/auths/signin')
    assert.equal(captured[0].body.email, 'demo@example.com')
    assert.equal(captured[0].body.password.length, 64)
    assert.ok(captured[0].headers.timezone, 'auth v2 requires timezone header')
    assert.equal(captured[0].headers.Version, getQwenWebVersion())
    assert.equal(captured[0].headers.source, 'web')
    assert.equal(captured[0].headers['x-request-origin'], config.qwenChatProxyUrl)
  } finally {
    axios.post = originalPost
  }
})

test('TokenManager.refreshToken prefers refresh_token endpoint and falls back to password login on failure', async () => {
  const originalGet = axios.get
  const originalPost = axios.post
  const now = Math.floor(Date.now() / 1000)
  const oldRefresh = makeJwt({ id: 'u2', jti: 'old', type: 'refresh_token', iat: now - 100, exp: now + 86400 })
  const newAccess1 = makeJwt({ id: 'u2', type: 'access_token', iat: now, exp: now + 900 })
  const newRefresh1 = makeJwt({ id: 'u2', jti: 'new1', type: 'refresh_token', iat: now, exp: now + 2592000 })
  const fallbackAccess = makeJwt({ id: 'u2', type: 'access_token', iat: now, exp: now + 900 })
  const fallbackRefresh = makeJwt({ id: 'u2', jti: 'fb', type: 'refresh_token', iat: now, exp: now + 2592000 })

  let getCount = 0
  let postCount = 0

  axios.get = async (url, reqConfig) => {
    getCount++
    if (getCount === 1) {
      assert.equal(url, 'https://auth.qwen.ai/api/v2/auths/refresh')
      assert.ok(String(reqConfig?.headers?.cookie || '').includes(`refresh_token=${oldRefresh}`))
      return {
        status: 200,
        headers: {},
        data: { success: true, data: { access_token: newAccess1, refresh_token: newRefresh1 } }
      }
    }
    return {
      status: 200,
      headers: {},
      data: { success: false, data: { code: 'INVALID_TOKEN', details: 'expired' } }
    }
  }

  axios.post = async () => {
    postCount++
    return {
      status: 200,
      headers: {},
      data: { success: true, data: { access_token: fallbackAccess, refresh_token: fallbackRefresh } }
    }
  }

  try {
    const tm = new TokenManager()
    const refreshed = await tm.refreshToken({
      email: 'u2@example.com',
      password: 'pw',
      token: null,
      refreshToken: oldRefresh
    })
    assert.equal(getCount, 1)
    assert.equal(postCount, 0)
    assert.equal(refreshed.token, newAccess1)
    assert.equal(refreshed.refreshToken, newRefresh1)

    const fallback = await tm.refreshToken({
      email: 'u2@example.com',
      password: 'pw',
      token: null,
      refreshToken: oldRefresh
    })
    assert.equal(getCount, 2)
    assert.equal(postCount, 1)
    assert.equal(fallback.token, fallbackAccess)
    assert.equal(fallback.refreshToken, fallbackRefresh)
  } finally {
    axios.get = originalGet
    axios.post = originalPost
  }
})

test('TokenManager distinguishes legacy v1 JWT from v2 access_token and detects short-lived expiry buffer', () => {
  const tm = new TokenManager()
  const now = Math.floor(Date.now() / 1000)

  const legacyV1 = makeJwt({ id: 'u3', last_password_change: 0, exp: now + 3600 })
  const freshV2 = makeJwt({ id: 'u3', type: 'access_token', iat: now, exp: now + 900 })
  const expiringV2 = makeJwt({ id: 'u3', type: 'access_token', iat: now - 840, exp: now + 60 })

  assert.equal(tm.isV2AccessToken(legacyV1), false)
  assert.equal(tm.isAccessTokenExpiringSoon(legacyV1, 120), true)

  assert.equal(tm.isV2AccessToken(freshV2), true)
  assert.equal(tm.isAccessTokenExpiringSoon(freshV2, 120), false)

  assert.equal(tm.isV2AccessToken(expiringV2), true)
  assert.equal(tm.isAccessTokenExpiringSoon(expiringV2, 120), true)
})

test('buildRequestHeaders includes FE Version and Authorization Bearer when token is supplied', () => {
  const headers = buildRequestHeaders({ email: 'h@example.com' }, {
    chatBaseUrl: 'https://chat.qwen.ai',
    token: 'tok-abc',
    ssxmodItna: 'a',
    ssxmodItna2: 'b'
  })

  assert.equal(headers.Version, getQwenWebVersion())
  assert.equal(headers.Authorization, 'Bearer tok-abc')
  assert.ok(headers.cookie.includes('token=tok-abc'))
  assert.equal(headers.version, undefined)
})

test('getAccountCliState uses refreshExpires when present so 15m access_token does not trigger false warning', () => {
  const now = Date.now()
  const state = getAccountCliState({
    cli_info: null,
    cli_unavailable_reason: 'disabled',
    expires: Math.floor(now / 1000) + 600,
    refreshExpires: Math.floor(now / 1000) + 25 * 24 * 3600,
    stats: { chat: { input: 0, output: 0 }, cli: { calls: 0, input: 0, output: 0 } }
  }, {}, now)

  assert.equal(state.status.kind, 'active')
})

test('accountManager.ensureValidToken deduplicates concurrent refreshes for the same account', async () => {
  const accountManager = require('../src/utils/account.js')
  const now = Math.floor(Date.now() / 1000)
  const expiring = makeJwt({ id: 'c1', type: 'access_token', iat: now - 850, exp: now + 30 })
  const fresh = makeJwt({ id: 'c1', type: 'access_token', iat: now, exp: now + 900 })

  const originalAccounts = accountManager.accountTokens
  const originalRefresh = accountManager.refreshAccountToken.bind(accountManager)

  let calls = 0
  const acc = { email: 'concurrent@example.com', password: 'pw', token: expiring, expires: now + 30 }
  accountManager.accountTokens = [acc]
  accountManager.refreshAccountToken = async (email) => {
    calls++
    await new Promise(r => setTimeout(r, 30))
    acc.token = fresh
    acc.expires = now + 900
    assert.equal(email, 'concurrent@example.com')
    return true
  }

  try {
    const results = await Promise.all([
      accountManager.ensureValidToken(acc),
      accountManager.ensureValidToken(acc),
      accountManager.ensureValidToken(acc),
      accountManager.ensureValidToken(acc)
    ])
    assert.equal(calls, 1)
    for (const r of results) {
      assert.equal(r.token, fresh)
    }
  } finally {
    accountManager.accountTokens = originalAccounts
    accountManager.refreshAccountToken = originalRefresh
  }
})

test('TokenManager backs off password signin on aliyun_waf HTML without blocking refresh_token', async () => {
  const originalPost = axios.post
  const originalGet = axios.get
  const now = Math.floor(Date.now() / 1000)
  const freshAccess = makeJwt({ id: 'w1', type: 'access_token', iat: now, exp: now + 900 })
  const validRefresh = makeJwt({ id: 'w1', jti: 'r1', type: 'refresh_token', iat: now, exp: now + 86400 })

  let postCalls = 0
  let getCalls = 0
  axios.post = async () => {
    postCalls++
    return {
      status: 200,
      headers: { 'content-type': 'text/html' },
      data: '<!doctype html><meta name="aliyun_waf_aa" content="abc">'
    }
  }
  axios.get = async () => {
    getCalls++
    return {
      status: 200,
      headers: {},
      data: { success: true, data: { access_token: freshAccess, refresh_token: validRefresh } }
    }
  }

  try {
    const tm = new TokenManager()
    const first = await tm.loginSession('a@example.com', 'pw', { email: 'a@example.com' })
    assert.equal(first, null)
    assert.equal(tm.isSigninBackedOff(), true)
    assert.equal(postCalls, 1)

    // 退避期内再次 signin 必须直接短路，不再锤击上游
    const second = await tm.loginSession('b@example.com', 'pw', { email: 'b@example.com' })
    assert.equal(second, null)
    assert.equal(postCalls, 1)

    // 但 refresh_token 无感续期不受 signin 退避影响
    const refreshed = await tm.refreshByRefreshToken(validRefresh, { email: 'a@example.com' })
    assert.ok(refreshed)
    assert.equal(refreshed.token, freshAccess)
    assert.equal(getCalls, 1)
  } finally {
    axios.post = originalPost
    axios.get = originalGet
  }
})


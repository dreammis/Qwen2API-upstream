const axios = require('axios')
const { sha256Encrypt, JwtDecode, generateUUID, getTimezoneHeader, jitter } = require('./tools')
const { logger } = require('./logger')
const { getProxyAgent, getChatBaseUrl, getAuthBaseUrl } = require('./proxy-helper')
const { buildUserAgent, getQwenWebVersion } = require('./header-profile')

/**
 * 从 Set-Cookie 响应头中兜底提取指定 Cookie 值
 * @param {string|string[]|undefined} setCookieHeader
 * @param {string} name
 * @returns {string|null}
 */
const extractCookieValue = (setCookieHeader, name) => {
    if (!setCookieHeader) return null
    const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader]
    const prefix = `${name}=`
    for (const item of list) {
        if (typeof item !== 'string') continue
        const firstPart = item.split(';')[0].trim()
        if (firstPart.startsWith(prefix)) {
            const value = firstPart.slice(prefix.length).trim()
            if (value) return value
        }
    }
    return null
}

/**
 * 判断认证响应或错误是否触发了上游阿里云 WAF / 限流拦截
 * @param {Object|null} response
 * @param {Object|null} error
 * @returns {boolean}
 */
const isAuthRateLimitedOrWaf = (response, error = null) => {
    const status = response?.status || error?.response?.status
    if (status === 429) return true
    const data = response?.data ?? error?.response?.data
    if (typeof data === 'string') {
        return /aliyun_waf|FAIL_SYS_USER_VALIDATE|RGV587|\/punish\?|<title>405<\/title>/i.test(data)
    }
    if (data && typeof data === 'object') {
        const code = String(data?.data?.code || data?.code || '')
        const ret = Array.isArray(data.ret) ? data.ret.join(',') : ''
        return /Too_Many_Requests|FAIL_SYS_USER_VALIDATE|RGV587/i.test(`${code},${ret}`)
    }
    return false
}

/**
 * 令牌管理器
 * 适配 Qwen v2 双令牌认证（auth.qwen.ai：15分钟 access_token + 30天 refresh_token）
 * 负责令牌的获取、验证、无感续期与密码兜底重登
 */
class TokenManager {
    constructor() {
        // Legacy default; overridden per-account when fingerprint is available
        this.defaultHeaders = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36'
        }
        // 密码登录触发阿里云 WAF / 限流后的退避截止时间戳，防止短时间内连续撞墙导致出口 IP 被长时惩罚
        this.signinBackoffUntil = 0
        this.lastAuthRateLimited = false
    }

    /**
     * 当前是否处于密码登录退避期（仅限制 signin，不影响 refresh_token 续期）
     * @returns {boolean}
     */
    isSigninBackedOff() {
        return Date.now() < this.signinBackoffUntil
    }

    /**
     * 获取 v2 登录端点
     * @returns {string} 登录端点URL
     */
    get loginEndpoint() {
        return `${getAuthBaseUrl()}/api/v2/auths/signin`
    }

    /**
     * 获取 v2 刷新端点
     * @returns {string} 刷新端点URL
     */
    get refreshEndpoint() {
        return `${getAuthBaseUrl()}/api/v2/auths/refresh`
    }

    /**
     * 构造符合 Qwen Web FE 0.3.x 的认证请求头
     * 注意：auth.qwen.ai 强校验 timezone、Version、source、origin、x-request-origin，
     * 缺少 timezone 会直接返回 Bad_Request (Invalid request header)。
     * @param {Object} [account]
     * @param {Object} [options]
     * @returns {Object}
     */
    _buildAuthHeaders(account, options = {}) {
        const chatBaseUrl = getChatBaseUrl()
        const ua = (account && account.fingerprint)
            ? buildUserAgent(account.fingerprint)
            : this.defaultHeaders['User-Agent']
        const language = (account && account.fingerprint && account.fingerprint.language) || 'zh-CN'
        const acceptLanguage = language.includes('-')
            ? `${language},${language.split('-')[0]};q=0.9`
            : `${language},zh;q=0.9`

        const headers = {
            'accept': 'application/json, text/plain, */*',
            'accept-language': acceptLanguage,
            'content-type': 'application/json',
            'origin': chatBaseUrl,
            'referer': `${chatBaseUrl}${options.refererPath || '/auth'}`,
            'source': 'web',
            'Version': getQwenWebVersion(),
            'timezone': getTimezoneHeader(),
            'x-request-origin': chatBaseUrl,
            'x-request-id': generateUUID(),
            'User-Agent': ua
        }

        if (options.cookie) {
            headers['cookie'] = options.cookie
        }

        return headers
    }

    /**
     * 解析 v2 / 兼容旧版认证响应中的双令牌
     * @param {Object} response - axios 响应对象
     * @param {string|null} [fallbackRefreshToken] - 刷新接口未轮换 refresh_token 时沿用旧值
     * @returns {{ token: string, expires: number, refreshToken: string|null, refreshExpires: number|null }|null}
     */
    _extractSessionFromResponse(response, fallbackRefreshToken = null) {
        const body = response?.data
        if (!body || typeof body !== 'object') {
            return null
        }

        if (body.success === false) {
            return null
        }

        const payload = (body.data && typeof body.data === 'object') ? body.data : body
        const accessToken = payload.access_token || payload.token || body.token || null
        if (!accessToken) {
            return null
        }

        const decodedAccess = this.validateToken(accessToken)
        if (!decodedAccess) {
            return null
        }

        const refreshToken = payload.refresh_token
            || body.refresh_token
            || extractCookieValue(response?.headers?.['set-cookie'], 'refresh_token')
            || fallbackRefreshToken
            || null

        const decodedRefresh = refreshToken ? this.validateToken(refreshToken) : null

        return {
            token: accessToken,
            expires: decodedAccess.exp,
            refreshToken,
            refreshExpires: decodedRefresh ? decodedRefresh.exp : null
        }
    }

    /**
     * 用户密码登录获取完整双令牌会话（v2 认证）
     * @param {string} email - 邮箱
     * @param {string} password - 密码
     * @param {Object} [account] - 账户对象（用于解析账号级代理与指纹）
     * @returns {Promise<{ token: string, expires: number, refreshToken: string|null, refreshExpires: number|null }|null>}
     */
    async loginSession(email, password, account) {
        if (this.isSigninBackedOff()) {
            const remainSec = Math.max(1, Math.ceil((this.signinBackoffUntil - Date.now()) / 1000))
            this.lastAuthRateLimited = true
            logger.warn(`${email} 跳过密码登录：上游认证处于限流退避期（剩余 ${remainSec} 秒）`, 'AUTH')
            return null
        }

        this.lastAuthRateLimited = false
        try {
            const proxyAgent = getProxyAgent(account)
            const requestConfig = {
                headers: this._buildAuthHeaders(account, { refererPath: '/auth' }),
                timeout: 15000
            }

            if (proxyAgent) {
                requestConfig.httpsAgent = proxyAgent
                requestConfig.proxy = false
            }

            const response = await axios.post(this.loginEndpoint, {
                email: email,
                password: sha256Encrypt(password)
            }, requestConfig)

            if (isAuthRateLimitedOrWaf(response)) {
                this.lastAuthRateLimited = true
                this.signinBackoffUntil = Date.now() + 3 * 60 * 1000
                logger.warn(`${email} 登录触发上游 WAF/频控拦截，暂停密码登录 3 分钟避免持续撞墙`, 'AUTH')
                return null
            }

            if (response.data && response.data.success === false) {
                const errCode = response.data?.data?.code || 'unknown'
                const errDetails = response.data?.data?.details || response.data?.message || '未知业务错误'
                logger.error(`${email} 登录被拒 (${errCode}): ${errDetails}`, 'AUTH')
                return null
            }

            const session = this._extractSessionFromResponse(response)
            if (session) {
                this.signinBackoffUntil = 0
                this.lastAuthRateLimited = false
                // 不在日志输出明文 JWT，避免凭据泄露
                logger.success(`${email} 登录成功 (refresh_token: ${session.refreshToken ? '已获取' : '无'})`, 'AUTH')
                return session
            }

            logger.error(`${email} 登录响应缺少有效令牌`, 'AUTH')
            return null
        } catch (error) {
            if (isAuthRateLimitedOrWaf(error.response, error)) {
                this.lastAuthRateLimited = true
                this.signinBackoffUntil = Date.now() + 3 * 60 * 1000
                logger.warn(`${email} 登录触发上游限流 (${error.response?.status || 'waf'})，暂停密码登录 3 分钟`, 'AUTH')
                return null
            }
            if (error.response) {
                logger.error(`${email} 登录失败 (${error.response.status})`, 'AUTH', '', error)
            } else if (error.request) {
                logger.error(`${email} 登录失败: 网络请求超时或无响应`, 'AUTH')
            } else {
                logger.error(`${email} 登录失败`, 'AUTH', '', error)
            }
            return null
        }
    }

    /**
     * 用户登录获取令牌（向后兼容接口，返回 access_token 字符串）
     * 若传入了 account 对象，会同步将 refreshToken / refreshExpires 写回该对象。
     * @param {string} email - 邮箱
     * @param {string} password - 密码
     * @param {Object} [account] - 账户对象
     * @returns {Promise<string|null>} access_token 或 null
     */
    async login(email, password, account) {
        const session = await this.loginSession(email, password, account)
        if (!session) {
            return null
        }

        if (account && typeof account === 'object') {
            account.refreshToken = session.refreshToken
            account.refreshExpires = session.refreshExpires
        }

        return session.token
    }

    /**
     * 使用 refresh_token 无感换取新的 access_token（避免频繁密码登录触发限流）
     * @param {string} refreshToken - 30 天有效的 refresh_token
     * @param {Object} [account] - 账户对象
     * @returns {Promise<{ token: string, expires: number, refreshToken: string|null, refreshExpires: number|null }|null>}
     */
    async refreshByRefreshToken(refreshToken, account) {
        if (!refreshToken) return null

        const email = account?.email || 'unknown'
        try {
            const proxyAgent = getProxyAgent(account)
            const requestConfig = {
                headers: this._buildAuthHeaders(account, {
                    refererPath: '/',
                    cookie: `refresh_token=${refreshToken}`
                }),
                timeout: 15000
            }

            if (proxyAgent) {
                requestConfig.httpsAgent = proxyAgent
                requestConfig.proxy = false
            }

            const response = await axios.get(this.refreshEndpoint, requestConfig)

            if (response.data && response.data.success === false) {
                const errCode = response.data?.data?.code || 'unknown'
                const errDetails = response.data?.data?.details || response.data?.message || '未知业务错误'
                logger.warn(`${email} 使用 refresh_token 续期被拒 (${errCode}): ${errDetails}`, 'TOKEN')
                return null
            }

            const session = this._extractSessionFromResponse(response, refreshToken)
            if (!session) {
                logger.warn(`${email} refresh_token 续期响应缺少有效令牌`, 'TOKEN')
                return null
            }

            logger.info(`${email} 使用 refresh_token 无感续期成功`, 'TOKEN', '🔄')
            return session
        } catch (error) {
            const status = error.response?.status
            logger.warn(`${email} 使用 refresh_token 续期失败${status ? ` (${status})` : ''}: ${error.message}`, 'TOKEN')
            return null
        }
    }

    /**
     * 验证令牌是否有效（结构完整且未过期）
     * @param {string} token - JWT令牌
     * @returns {Object|null} 解码后的令牌信息或null
     */
    validateToken(token) {
        try {
            if (!token) return null

            const decoded = JwtDecode(token)
            if (!decoded || !decoded.exp) {
                return null
            }

            const now = Math.floor(Date.now() / 1000)
            if (decoded.exp <= now) {
                return null // 令牌已过期
            }

            return decoded
        } catch (error) {
            logger.error('令牌验证失败', 'TOKEN', '', error)
            return null
        }
    }

    /**
     * 判断访问令牌是否为新版 v2 access_token（包含 type: 'access_token'）。
     * 旧版 v1 signin 签发的 209 字符 JWT 无 type 字段，会被 v2 接口返回 401 拒绝。
     * @param {string} token
     * @returns {boolean}
     */
    isV2AccessToken(token) {
        const decoded = this.validateToken(token)
        return Boolean(decoded && decoded.type === 'access_token')
    }

    /**
     * 检查短效 access_token 是否已过期或即将在 bufferSeconds 秒内过期
     * @param {string} token - JWT访问令牌
     * @param {number} [bufferSeconds=120] - 提前刷新缓冲秒数（默认2分钟）
     * @returns {boolean} 是否需要刷新
     */
    isAccessTokenExpiringSoon(token, bufferSeconds = 120) {
        const decoded = this.validateToken(token)
        if (!decoded) return true
        // 旧版 v1 JWT 无 type 字段，v2 接口会 401 拒绝，强制触发刷新
        if (decoded.type && decoded.type !== 'access_token') return true
        if (!decoded.type) return true

        const now = Math.floor(Date.now() / 1000)
        return decoded.exp - now < bufferSeconds
    }

    /**
     * 检查令牌是否即将过期
     * @param {string} token - JWT令牌
     * @param {number} thresholdHours - 过期阈值（小时）
     * @returns {boolean} 是否即将过期
     */
    isTokenExpiringSoon(token, thresholdHours = 6) {
        const decoded = this.validateToken(token)
        if (!decoded) return true // 无效令牌视为即将过期

        const now = Math.floor(Date.now() / 1000)
        const thresholdSeconds = thresholdHours * 60 * 60
        return decoded.exp - now < thresholdSeconds
    }

    /**
     * 获取令牌剩余有效时间（小时）
     * @param {string} token - JWT令牌
     * @returns {number} 剩余小时数，-1表示无效令牌
     */
    getTokenRemainingHours(token) {
        const decoded = this.validateToken(token)
        if (!decoded) return -1

        const now = Math.floor(Date.now() / 1000)
        const remainingSeconds = decoded.exp - now
        return Math.max(0, Math.round(remainingSeconds / 3600))
    }

    /**
     * 刷新单个账户的令牌
     * 优先用 30 天有效的 refreshToken 无感续期；失败或无 refreshToken 时自动回退到 v2 密码登录。
     * @param {Object} account - 账户对象 {email, password, token, expires, refreshToken, refreshExpires}
     * @returns {Promise<Object|null>} 更新后的账户对象或null
     */
    async refreshToken(account) {
        try {
            let session = null

            // 1. 优先尝试 refresh_token 无感续期
            if (account.refreshToken && this.validateToken(account.refreshToken)) {
                session = await this.refreshByRefreshToken(account.refreshToken, account)
            }

            // 2. 无有效 refresh_token 或续期失败时，回退密码登录
            if (!session) {
                if (!account.email || !account.password) {
                    logger.error(`账户 ${account.email || 'unknown'} 缺少登录凭据，无法刷新令牌`, 'TOKEN')
                    return null
                }
                session = await this.loginSession(account.email, account.password, account)
            }

            if (!session || !session.token) {
                return null
            }

            const updatedAccount = {
                ...account,
                token: session.token,
                expires: session.expires,
                refreshToken: session.refreshToken || account.refreshToken || null,
                refreshExpires: session.refreshExpires || account.refreshExpires || null
            }

            const remainingMinutes = Math.max(0, Math.round((session.expires - Math.floor(Date.now() / 1000)) / 60))
            const refreshHours = updatedAccount.refreshToken ? this.getTokenRemainingHours(updatedAccount.refreshToken) : -1
            logger.success(
                `令牌刷新成功: ${account.email} (access剩余: ${remainingMinutes}分钟${refreshHours >= 0 ? `, refresh剩余: ${refreshHours}小时` : ''})`,
                'TOKEN'
            )

            return updatedAccount
        } catch (error) {
            logger.error(`刷新令牌失败 (${account.email})`, 'TOKEN', '', error)
            return null
        }
    }

    /**
     * 批量刷新即将过期的令牌
     * @param {Array} accounts - 账户列表
     * @param {number} thresholdHours - 过期阈值（小时）
     * @param {Function} onEachRefresh - 每次刷新成功后的回调函数 (updatedAccount, index, total) => void
     * @returns {Promise<Object>} 刷新结果 {refreshed: Array, failed: Array}
     */
    async batchRefreshTokens(accounts, thresholdHours = 24, onEachRefresh = null) {
        const needsRefresh = accounts.filter(account => {
            const checkToken = account.refreshToken || account.token
            return this.isTokenExpiringSoon(checkToken, thresholdHours) || this.isAccessTokenExpiringSoon(account.token, 120)
        })

        if (needsRefresh.length === 0) {
            logger.info('没有需要刷新的令牌', 'TOKEN')
            return { refreshed: [], failed: [] }
        }

        logger.info(`发现 ${needsRefresh.length} 个令牌需要刷新`, 'TOKEN')

        const refreshed = []
        const failed = []

        for (let i = 0; i < needsRefresh.length; i++) {
            const account = needsRefresh[i]
            const updatedAccount = await this.refreshToken(account)

            if (updatedAccount) {
                refreshed.push(updatedAccount)

                // 如果提供了回调函数，立即调用
                if (onEachRefresh && typeof onEachRefresh === 'function') {
                    try {
                        await onEachRefresh(updatedAccount, i + 1, needsRefresh.length)
                    } catch (error) {
                        logger.error(`刷新回调函数执行失败 (${account.email})`, 'TOKEN', '', error)
                    }
                }
            } else {
                failed.push(account)
            }

            // 添加延迟避免请求过于频繁 (jitter breaks machine-perfect timing)
            await this._delay(jitter(1000))
        }

        logger.success(`令牌刷新完成: 成功 ${refreshed.length} 个，失败 ${failed.length} 个`, 'TOKEN')
        return { refreshed, failed }
    }

    /**
     * 获取健康的令牌统计信息
     * 对于新版双令牌账户，只要 refreshToken 未过期且距离到期超过 6 小时即视为会话有效（valid），
     * 避免短效 15 分钟 access_token 导致全部账户被误判为 expiringSoon。
     * @param {Array} accounts - 账户列表
     * @returns {Object} 统计信息
     */
    getTokenHealthStats(accounts) {
        const stats = {
            total: accounts.length,
            valid: 0,
            expired: 0,
            expiringSoon: 0,
            invalid: 0
        }

        accounts.forEach(account => {
            const sessionToken = account.refreshToken || account.token
            if (!sessionToken) {
                stats.invalid++
                return
            }

            const decoded = this.validateToken(sessionToken)
            if (!decoded) {
                stats.invalid++
                return
            }

            const now = Math.floor(Date.now() / 1000)
            if (decoded.exp <= now) {
                stats.expired++
            } else if (this.isTokenExpiringSoon(sessionToken, 6)) {
                stats.expiringSoon++
            } else {
                stats.valid++
            }
        })

        return stats
    }

    /**
     * 延迟函数
     * @param {number} ms - 延迟毫秒数
     * @private
     */
    async _delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms))
    }
}

module.exports = TokenManager

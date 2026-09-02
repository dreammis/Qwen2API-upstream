const fs = require('fs')
const path = require('path')
const config = require('../config')
const { logger } = require('./logger')

/**
 * 判断缓存中的 OSS 地址是否仍然有效。
 * Qwen 返回的 file_url 是带签名的临时地址，不能仅按文件是否存在判断缓存命中。
 * @param {string} url - 缓存的图片地址
 * @returns {boolean} 地址是否仍可用于上游请求
 */
const isCacheUrlValid = (url) => {
  if (typeof url !== 'string' || !url.trim()) {
    return false
  }

  try {
    const parsedUrl = new URL(url)
    const expiresIn = parsedUrl.searchParams.get('x-oss-expires')
    const ossDate = parsedUrl.searchParams.get('x-oss-date')

    // 没有 OSS 过期字段时，按普通公开地址处理，保持原有缓存行为。
    if (expiresIn === null && ossDate === null) {
      return true
    }

    if (!expiresIn || !ossDate || !/^\d{8}T\d{6}Z$/.test(ossDate)) {
      return false
    }

    const year = Number(ossDate.slice(0, 4))
    const month = Number(ossDate.slice(4, 6))
    const day = Number(ossDate.slice(6, 8))
    const hour = Number(ossDate.slice(9, 11))
    const minute = Number(ossDate.slice(11, 13))
    const second = Number(ossDate.slice(13, 15))
    const issuedAt = Date.UTC(year, month - 1, day, hour, minute, second)
    const expiresAt = issuedAt + Number(expiresIn) * 1000

    return Number.isFinite(expiresAt) && Date.now() < expiresAt
  } catch (e) {
    return false
  }
}

class imgCacheManager {
  constructor() {
    this.cacheMap = new Map()
  }

  cacheIsExist(signature) {
    try {
      const cachePath = path.join(__dirname, '../../caches', `${signature}.txt`)
      let cachedUrl = null

      if (config.cacheMode === 'default') {
        cachedUrl = this.cacheMap.get(signature)
      } else {
        if (!fs.existsSync(cachePath)) {
          return false
        }
        cachedUrl = fs.readFileSync(cachePath, 'utf-8').trim()
      }

      if (!isCacheUrlValid(cachedUrl)) {
        if (config.cacheMode === 'default') {
          this.cacheMap.delete(signature)
        } else {
          // 删除已过期的签名地址，下一次请求会重新上传原始图片。
          fs.unlinkSync(cachePath)
        }
        return false
      }

      return true
    } catch (e) {
      logger.error('缓存检查失败', 'CACHE', '', e)
      return false
    }
  }

  addCache(signature, url) {
    try {
      const isExist = this.cacheIsExist(signature)

      if (isExist) {
        return false
      } else {

        if (config.cacheMode === 'default') {
          this.cacheMap.set(signature, url)
        } else {
          const cachePath = path.join(__dirname, '../../caches', `${signature}.txt`)
          fs.writeFileSync(cachePath, url)
        }

        return true

      }
    } catch (e) {
      logger.error('添加缓存失败', 'CACHE', '', e)
      return false
    }
  }

  getCache(signature) {
    try {
      const cachePath = path.join(__dirname, '../../caches', `${signature}.txt`)
      const isExist = this.cacheIsExist(signature)

      if (isExist) {
        if (config.cacheMode === 'default') {
          return {
            status: 200,
            url: this.cacheMap.get(signature)
          }
        } else {
          const data = fs.readFileSync(cachePath, 'utf-8')
          return {
            status: 200,
            url: data
          }
        }
      } else {
        return {
          status: 404,
          url: null
        }
      }
    } catch (e) {
      logger.error('获取缓存失败', 'CACHE', '', e)
      return {
        status: 500,
        url: null
      }
    }
  }
}

module.exports = imgCacheManager

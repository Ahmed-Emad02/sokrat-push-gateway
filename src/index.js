/**
 * Sokrat VOICE Push-to-Wake Gateway
 * ---------------------------------------------------------
 * Maps PBX extensions -> mobile device push tokens and wakes the
 * Sokrat mobile app on incoming calls so it can connect to
 * Asterisk over a fresh WebSocket. iOS uses CallKit; Android uses
 * the app's native full-screen incoming-call notification.
 *
 * Endpoints
 *   POST /api/push/register-device   Mobile app token registration
 *   POST /api/push/remove-device     Token de-registration (logout)
 *   GET  /api/push/incoming-call     Asterisk dialplan webhook
 *   GET  /health                     Liveness
 *
 * Env (.env)
 *   PORT            default 8095
 *   DB_HOST         default 127.0.0.1
 *   DB_USER         default root
 *   DB_PASS         supplied through deployment environment
 *   DB_NAME         default asterisk
 *   APNS_ENABLED    true / false
 *   APNS_KEY_FILE   path to VoIP .p8 key
 *   APNS_KEY_ID     key id
 *   APNS_TEAM_ID    team id
 *   APNS_TOPIC      default com.sokrat.voice.voip
 *   APNS_ENV        production | development
 *   FCM_ENABLED     true / false
 *   GOOGLE_APPLICATION_CREDENTIALS  path to firebase service-account json
 */
'use strict';

require('dotenv').config();

const fs = require('fs');
const path = require('path');
const express = require('express');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const { isPermanentTokenError } = require('./push-errors');
const UUID_PATTERN =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CALL_NAMESPACE = Buffer.from('b32a7f284bcc5a56a51f2ad6f65f746b', 'hex');

function formatUuid(bytes) {
    const hex = bytes.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-` +
        `${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function normalizeCallId(value) {
    const input = String(value || '').trim();
    if (!input || input.length > 128) throw new Error('callId is required');
    if (UUID_PATTERN.test(input)) return input.toLowerCase();
    const digest = crypto.createHash('sha1')
        .update(Buffer.concat([CALL_NAMESPACE, Buffer.from(input, 'utf8')]))
        .digest()
        .subarray(0, 16);
    digest[6] = (digest[6] & 0x0f) | 0x50;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    return formatUuid(digest);
}

function tokenFingerprint(token) {
    return crypto.createHash('sha256').update(String(token)).digest('hex').slice(0, 12);
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
require('./mobile-ice')(app);
require('./contacts-proxy').installContactsProxy(app);

const PORT = parseInt(process.env.PORT, 10) || 8095;

// ----------------------------------------------------------------------------
// MySQL device registry
// ----------------------------------------------------------------------------
const dbConfig = {
    host: process.env.DB_HOST || '127.0.0.1',
    port: parseInt(process.env.DB_PORT, 10) || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASS !== undefined ? process.env.DB_PASS : '',
    database: process.env.DB_NAME || 'asterisk',
    connectionLimit: 10,
    waitForConnections: true
};

let pool;
try {
    pool = mysql.createPool(dbConfig);
} catch (err) {
    console.error('[push-gateway] MySQL pool init failed:', err.message);
}

// Push providers (loaded lazily; health reports disabled/failed providers)
let apnsProvider = null;
let apnsReady = false;
let fcmApp = null;
let fcmMessaging = null;
let fcmReady = false;

const PUSH_DIR = '/var/lib/sokrat-gateway/push';
const PUSH_FCM_FILE = path.join(PUSH_DIR, 'firebase-service-account.json');
const PUSH_APNS_KEY = path.join(PUSH_DIR, 'apns', 'AuthKey.p8');
const PUSH_APNS_META = path.join(PUSH_DIR, 'apns.json');
const PUSH_REVISION_FILE = path.join(PUSH_DIR, 'revision');

function readPushMetadata() {
    try {
        const value = JSON.parse(fs.readFileSync(PUSH_APNS_META, 'utf8'));
        return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } catch (_) {
        return {};
    }
}

async function initApns() {
    apnsProvider = null;
    apnsReady = false;
    try {
        if (process.env.APNS_ENABLED === 'false') return;
        const { ApnsClient, Notification } = require('apns2');
        const metadata = readPushMetadata();
        const keyFile = fs.existsSync(PUSH_APNS_KEY)
            ? PUSH_APNS_KEY
            : (process.env.APNS_KEY_FILE || '');
        const keyId = metadata.keyId || process.env.APNS_KEY_ID;
        const teamId = metadata.teamId || process.env.APNS_TEAM_ID;
        if (!keyFile || !fs.existsSync(keyFile)) {
            if (process.env.APNS_ENABLED === 'true') throw new Error('APNs key file not set');
            return;
        }
        if (!keyId || !teamId) throw new Error('APNs key ID and team ID are required');
        const topic = metadata.topic || process.env.APNS_TOPIC || 'com.sokrat.voice.voip';
        const environment = metadata.environment || process.env.APNS_ENV || 'production';

        const client = new ApnsClient({
            token: {
                key: path.resolve(keyFile),
                keyId,
                teamId
            },
            // 'production' | 'development' — voip push issues are sent to production
            environment
        });

        apnsProvider = {
            async send(deviceToken, payload) {
                const notification = new Notification(deviceToken, {
                    payload: {
                        callerId: payload.callerId || '',
                        callerName: payload.callerName || 'Incoming Call',
                        extension: payload.extension || '',
                        timestamp: payload.timestamp || Date.now(),
                        msg: payload.msg || 'incoming-call',
                        callId: payload.callId,
                        sipWss: payload.sipWss || ''
                    },
                    apns: {
                        topic,
                        pushType: 'voip',
                        priority: 10,
                        expiration: Math.floor(Date.now() / 1000) + 60
                    }
                });
                return client.send(notification);
            }
        };
        apnsReady = true;
        console.log('[push-gateway] APNs provider ready');
    } catch (err) {
        console.error('[push-gateway] APNs init failed (continue without):', err.message);
    }
}

async function initFcm() {
    fcmMessaging = null;
    fcmReady = false;
    try {
        const { initializeApp, cert, deleteApp } = require('firebase-admin/app');
        const { getMessaging } = require('firebase-admin/messaging');
        if (fcmApp) {
            try { await deleteApp(fcmApp); } catch (_) {}
            fcmApp = null;
        }
        if (process.env.FCM_ENABLED === 'false') {
            console.log('[push-gateway] FCM explicitly disabled via FCM_ENABLED=false');
            return;
        }

        let credentialSource = null;
        const envPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;
        const standardPath = '/etc/sokrat/firebase/service-account.json';

        if (fs.existsSync(PUSH_FCM_FILE)) {
            credentialSource = PUSH_FCM_FILE;
        } else if (envPath && fs.existsSync(envPath)) {
            credentialSource = envPath;
        } else if (fs.existsSync(standardPath)) {
            credentialSource = standardPath;
        }

        if (!credentialSource) {
            console.warn('[push-gateway] No Firebase service account credentials found. FCM disabled.');
            return;
        }

        fcmApp = initializeApp({
            credential: cert(credentialSource)
        });
        fcmMessaging = getMessaging(fcmApp);
        fcmReady = true;
        const credentialLabel = path.basename(credentialSource);
        console.log(`[push-gateway] FCM provider ready (using ${credentialLabel})`);
    } catch (err) {
        console.error('[push-gateway] FCM init failed (continue without):', err.message);
    }
}

async function reloadPushProviders() {
    await Promise.all([initApns(), initFcm()]);
}

function pushRevisionToken() {
    try {
        const info = fs.statSync(PUSH_REVISION_FILE);
        return `${info.mtimeMs}:${info.size}`;
    } catch (_) {
        return null;
    }
}

function watchPushCredentials() {
    let revision = pushRevisionToken();
    const timer = setInterval(() => {
        const next = pushRevisionToken();
        if (!next || next === revision) return;
        revision = next;
        reloadPushProviders().catch((error) => {
            console.error('[push-gateway] push credential reload failed:', error.message);
        });
    }, 2000);
    timer.unref();
}

const CALL_PUSH_TTL_MS = 15_000;
const CANCEL_PUSH_TTL_MS = 120_000;

function androidCallMessage(dev, call) {
    const cancel = call.msg === 'cancel-call' || call.type === 'cancel-call';
    const keepalive = call.msg === 'wake' || call.msg === 'keepalive' || call.type === 'keepalive';
    const incoming = !cancel && !keepalive;
    const ttl = cancel ? CANCEL_PUSH_TTL_MS : (incoming ? CALL_PUSH_TTL_MS : undefined);
    return {
        token: dev.token,
        android: ttl === undefined ? { priority: 'high' } : { priority: 'high', ttl },
        data: {
            msg: cancel ? 'cancel-call' : (call.msg || 'incoming-call'),
            type: cancel ? 'cancel-call' : (call.type || 'incoming-call'),
            callerId: call.callerId || '',
            callerName: call.callerName || 'Incoming Call',
            extension: call.extension || '',
            timestamp: String(call.timestamp || Date.now()),
            callId: call.callId || '',
            sipWss: call.sipWss || ''
        }
    };
}

async function buildCtx() {
    const ctx = { apnsReady, fcmReady, apnsProvider, fcmApp };
    ctx.sendToDevice = async function (dev, call) {
        if (dev.platform === 'ios') {
            if (!apnsReady || !apnsProvider) throw new Error('APNs provider unavailable');
            return await apnsProvider.send(dev.voip_token, call);
        }
        if (dev.platform === 'android') {
            if (!fcmReady || !fcmMessaging) throw new Error('FCM provider unavailable');
            if (call.type === 'chat-message') {
                return await fcmMessaging.send({
                    token: dev.token,
                    notification: {
                        title: String(call.title || 'New chat message').slice(0, 80),
                        body: String(call.preview || 'Chat message').slice(0, 160),
                    },
                    android: { priority: 'high' },
                    data: {
                        msg: 'chat-message',
                        type: 'chat-message',
                        conversationId: String(call.conversationId || ''),
                        messageId: String(call.messageId || ''),
                        senderExtension: String(call.senderExtension || ''),
                        extension: String(call.extension || ''),
                        preview: String(call.preview || ''),
                        timestamp: String(call.timestamp || Date.now()),
                    },
                });
            }
            return await fcmMessaging.send(androidCallMessage(dev, call));
        }
        throw new Error(`Unsupported platform: ${dev.platform}`);
    };
    return ctx;
}

// ----------------------------------------------------------------------------
// Routes
// ----------------------------------------------------------------------------

function dbGuard(res) {
    if (!pool) {
        console.error('[push-gateway] MySQL pool unavailable (check DB_HOST/DB_USER/DB_PASS)');
        return res.status(503).json({ success: false, error: 'database unavailable' });
    }
    return null;
}

// Mobile app calls this on login / token refresh to bind a device to an extension
app.post('/api/push/register-device', async (req, res) => {
    try {
        if (dbGuard(res)) return;
        const { extension, platform, token, voipToken, deviceUuid, appVersion } = req.body || {};
        if (!extension || !platform || !token || !deviceUuid) {
            return res.status(400).json({
                success: false,
                error: 'extension, platform, token and deviceUuid are required'
            });
        }
        if (!['ios', 'android'].includes(platform)) {
            return res.status(400).json({ success: false, error: 'platform must be ios or android' });
        }
        if (!UUID_PATTERN.test(String(deviceUuid))) {
            return res.status(400).json({ success: false, error: 'deviceUuid must be a UUID' });
        }
        if (platform === 'ios' && !voipToken) {
            return res.status(400).json({ success: false, error: 'voipToken is required for ios' });
        }

        for (let attempt = 0; attempt < 3; attempt++) {
            try {
                await pool.execute(
                    'DELETE FROM mobile_devices WHERE token = ? AND NOT (platform = ? AND device_uuid = ?)',
                    [String(token), platform, String(deviceUuid)]
                );
                await pool.execute(
                    `INSERT INTO mobile_devices
                        (extension, platform, token, voip_token, device_uuid, app_version, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, NOW())
                     ON DUPLICATE KEY UPDATE
                        extension = VALUES(extension),
                        token = VALUES(token),
                        voip_token = VALUES(voip_token),
                        app_version = VALUES(app_version),
                        updated_at = NOW(),
                        last_push_error = NULL`,
                    [
                        String(extension),
                        platform,
                        String(token),
                        platform === 'ios' ? String(voipToken) : null,
                        String(deviceUuid),
                        String(appVersion || '').slice(0, 40) || null
                    ]
                );
                break;
            } catch (retryErr) {
                if (retryErr.code === 'ER_LOCK_DEADLOCK' && attempt < 2) {
                    await new Promise((resolve) => setTimeout(resolve, 50 * (attempt + 1)));
                    continue;
                }
                throw retryErr;
            }
        }

        console.log(
            `[device=${deviceUuid} token=${tokenFingerprint(token)}] registered extension=${extension}`
        );
        res.json({ success: true });
    } catch (err) {
        console.error('[push-gateway] register-device error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});
// Logout: remove a single device token (de-register, do not hurt other tokens)
app.post('/api/push/remove-device', async (req, res) => {
    try {
        if (dbGuard(res)) return;
        const { platform, deviceUuid } = req.body || {};
        if (!platform || !UUID_PATTERN.test(String(deviceUuid || ''))) {
            return res.status(400).json({
                success: false,
                error: 'platform and valid deviceUuid are required'
            });
        }
        await pool.execute(
            'DELETE FROM mobile_devices WHERE platform = ? AND device_uuid = ?',
            [String(platform), String(deviceUuid)]
        );
        res.json({ success: true });
    } catch (err) {
        console.error('[push-gateway] remove-device error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// Asterisk dialplan triggers this when an incoming call targets a mobile extension
app.get('/api/push/incoming-call', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
        const callee = String(req.query.callee || '').trim();
        const caller = String(req.query.caller || '').trim();
        const callerName = String(req.query.callerName || caller || 'Incoming Call').trim();
        const sipWss = String(req.query.sipWss || '').trim();
        let callId;
        try {
            callId = normalizeCallId(req.query.callId);
        } catch (error) {
            return res.status(400).json({ success: false, error: error.message });
        }
        if (!callee) {
            return res.status(400).json({ success: false, error: 'callee is required' });
        }
        if (dbGuard(res)) return;

        const [devices] = await pool.execute(
            `SELECT * FROM mobile_devices
             WHERE extension = ? AND updated_at > (NOW() - INTERVAL 90 DAY)
             ORDER BY updated_at DESC`,
            [callee]
        );
        const ctx = await buildCtx();
        const callPayload = {
            callerId: caller,
            callerName,
            extension: callee,
            timestamp: Date.now(),
            callId,
            sipWss
        };

        console.log(`[callId=${callId}] dispatching callee=${callee} devices=${devices.length}`);
        let dispatched = 0;
        const errors = [];
        for (const dev of devices) {
            try {
                await ctx.sendToDevice(dev, callPayload);
                dispatched++;
                console.log(
                    `[callId=${callId} device=${dev.device_uuid || dev.id}] provider accepted`
                );
            } catch (err) {
                const message = String(err.message || err);
                errors.push({ platform: dev.platform, err: message });
                console.warn(
                    `[callId=${callId} device=${dev.device_uuid || dev.id}] push failed: ${message}`
                );
                if (isPermanentTokenError(err)) {
                    await pool.execute('DELETE FROM mobile_devices WHERE id = ?', [dev.id]);
                    console.warn(`[callId=${callId} device=${dev.id}] invalid token deleted`);
                } else {
                    await pool.execute(
                        'UPDATE mobile_devices SET last_push_error = CURRENT_TIMESTAMP WHERE id = ?',
                        [dev.id]
                    );
                }
            }
        }
        res.json({ status: 'dispatched', callId, count: dispatched, errors });
    } catch (err) {
        console.error('[push-gateway] incoming-call error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// Asterisk dialplan triggers this when a caller hangs up before the mobile answers
app.get('/api/push/cancel-call', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
        const callee = String(req.query.callee || '').trim();
        let callId;
        try {
            callId = normalizeCallId(req.query.callId);
        } catch (error) {
            return res.status(400).json({ success: false, error: error.message });
        }
        if (!callee) {
            return res.status(400).json({ success: false, error: 'callee is required' });
        }
        if (dbGuard(res)) return;

        const [devices] = await pool.execute(
            `SELECT * FROM mobile_devices
             WHERE extension = ? AND updated_at > (NOW() - INTERVAL 90 DAY)
             ORDER BY updated_at DESC`,
            [callee]
        );
        const ctx = await buildCtx();
        const callPayload = {
            msg: 'cancel-call',
            callerId: '',
            callerName: '',
            extension: callee,
            timestamp: Date.now(),
            callId,
            sipWss: ''
        };

        console.log(`[callId=${callId}] cancel callee=${callee} devices=${devices.length}`);
        let count = 0;
        for (const dev of devices) {
            try {
                await ctx.sendToDevice(dev, callPayload);
                count++;
                console.log(
                    `[callId=${callId} device=${dev.device_uuid || dev.id}] cancel accepted`
                );
            } catch (err) {
                console.warn(
                    `[callId=${callId} device=${dev.device_uuid || dev.id}] cancel push failed: ${err.message}`
                );
            }
        }
        res.json({ status: 'cancelled', callId, count });
    } catch (err) {
        console.error('[push-gateway] cancel-call error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// Liveness
app.get('/health', async (req, res) => {
    let database = false;
    try {
        await pool.query('SELECT 1');
        database = true;
    } catch (_) {}
    const ready = database;
    res.status(ready ? 200 : 503).json({
        status: ready ? 'ok' : 'degraded',
        service: 'sokrat-push-gateway',
        database,
        apns: apnsReady,
        fcm: fcmReady,
        timestamp: new Date().toISOString()
    });
});

// Reconcile calls that arrived while the app/device was offline. The app
// passes its device UUID so an extension list cannot be harvested anonymously.
app.get('/api/push/missed-calls', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
        if (dbGuard(res)) return;
        const extension = String(req.query.extension || '').trim();
        const deviceUuid = String(req.query.deviceUuid || '').trim();
        const since = new Date(String(req.query.since || ''));
        if (!extension || !UUID_PATTERN.test(deviceUuid)) {
            return res.status(400).json({ success: false, error: 'extension and deviceUuid are required' });
        }
        if (Number.isNaN(since.getTime())) {
            return res.status(400).json({ success: false, error: 'since must be an ISO timestamp' });
        }
        const [devices] = await pool.execute(
            'SELECT id FROM mobile_devices WHERE extension = ? AND device_uuid = ?',
            [extension, deviceUuid]
        );
        if (!devices.length) {
            return res.status(403).json({ success: false, error: 'device is not registered for this extension' });
        }
        const snapshotAt = new Date();
        const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 100));
        const offset = Math.max(0, parseInt(req.query.offset, 10) || 0);
        // CDR rows are written at hangup, but calldate is the call start time.
        // Keep a short overlap so a row inserted after a sync snapshot is still
        // visible. This is a legacy-path fallback; the tenant store uses an
        // exact insertion cursor.
        const cdrOverlapMs = 15 * 60 * 1000;
        const querySince = new Date(since.getTime() - cdrOverlapMs);
        const [rows] = await pool.execute(
            `SELECT c.calldate, c.src, c.dst, c.disposition, c.uniqueid,
                    u.name AS caller_name
               FROM asteriskcdrdb.cdr c
               LEFT JOIN users u ON u.extension = c.src
              WHERE c.dst = ? AND c.calldate >= ?
                AND c.disposition IN ('NO ANSWER', 'BUSY', 'FAILED')
              ORDER BY c.calldate ASC, c.uniqueid ASC
              LIMIT ? OFFSET ?`,
            [extension, querySince, limit + 1, offset]
        );
        const hasMore = rows.length > limit;
        const pageRows = hasMore ? rows.slice(0, limit) : rows;
        const seen = new Set();
        const missedCalls = [];
        for (const row of pageRows) {
            const rawId = String(row.uniqueid || '');
            if (!rawId || seen.has(rawId)) continue;
            seen.add(rawId);
            missedCalls.push({
                callId: normalizeCallId(rawId),
                callerId: String(row.src || ''),
                callerName: String(row.caller_name || row.src || ''),
                extension,
                disposition: String(row.disposition || 'NO ANSWER'),
                timestamp: new Date(row.calldate).getTime(),
                duration: Number(row.duration || 0)
            });
        }
        res.json({
            success: true,
            missedCalls,
            hasMore,
            offset,
            nextSince: hasMore
                ? since.toISOString()
                : new Date(snapshotAt.getTime() - cdrOverlapMs).toISOString()
        });
    } catch (err) {
        console.error('[push-gateway] missed-calls error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// List PBX extensions for 1-click call transfer
app.get('/api/push/extensions', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
        if (dbGuard(res)) return;
        const [users] = await pool.execute(
            'SELECT extension, name FROM users ORDER BY CAST(extension AS UNSIGNED) ASC, extension ASC'
        );
        res.json({ success: true, extensions: users });
    } catch (err) {
        console.error('[push-gateway] get extensions error:', err);
        res.status(500).json({ success: false, error: err.message });
    }
});

// ----------------------------------------------------------------------------
// Asterisk AMI live volume control (mid-call mic gain via VOLUME(RX))
// ----------------------------------------------------------------------------
const net = require('net');
const AMI_HOST = process.env.AMI_HOST || '127.0.0.1';
const AMI_PORT = parseInt(process.env.AMI_PORT, 10) || 5038;

function amiCommand(actions) {
    const amiUser = process.env.AMI_USER;
    const amiPass = process.env.AMI_PASS;
    if (!amiUser || !amiPass) return Promise.reject(new Error('AMI credentials are not configured'));
    return new Promise((resolve, reject) => {
        const client = net.createConnection({ host: AMI_HOST, port: AMI_PORT }, () => {
            let req = `Action: Login\r\nUsername: ${amiUser}\r\nSecret: ${amiPass}\r\nEvents: off\r\n\r\n`;
            for (const act of actions) {
                for (const [k, v] of Object.entries(act)) {
                    req += `${k}: ${v}\r\n`;
                }
                req += '\r\n';
            }
            req += 'Action: Logoff\r\n\r\n';
            client.write(req);
        });

        let data = '';
        client.on('data', (chunk) => {
            data += chunk.toString();
        });

        client.on('end', () => {
            resolve(data);
        });

        client.on('error', (err) => {
            reject(err);
        });

        client.setTimeout(3000, () => {
            client.destroy();
            resolve(data);
        });
    });
}
const GAIN_MIN_DB = -30;
// Extended mic boost range; matches the app's 150% slider ceiling.
const GAIN_MAX_DB = 42;

function dbToAsteriskVolume(db) {
    const num = Math.max(GAIN_MIN_DB, Math.min(GAIN_MAX_DB, parseFloat(db) || 0));
    if (num === 0) return 0;
    if (num > 0) {
        return parseFloat(Math.pow(10, num / 20).toFixed(4));
    } else {
        return -parseFloat(Math.pow(10, -num / 20).toFixed(4));
    }
}

function parseConciseChannelLines(lines) {
    if (!Array.isArray(lines)) return [];
    const rows = [];
    for (const line of lines) {
        const cleanLine = String(line || '').replace(/^Output:\s*/, '').trim();
        if (!cleanLine || !cleanLine.includes('!')) continue;
        const parts = cleanLine.split('!');
        if (!parts[0]) continue;
        rows.push({
            channel: parts[0],
            callerId: parts[7] || '',
            bridgeId: parts[12] || '',
            uniqueId: parts[13] || ''
        });
    }
    return rows;
}

function findPjsipChannels(lines, ext) {
    if (!ext) return [];
    const rows = parseConciseChannelLines(lines);
    const direct = new Set();
    const byCallerId = new Set();
    for (const row of rows) {
        if (!row.channel.startsWith('PJSIP/')) continue;
        if (row.channel.startsWith(`PJSIP/${ext}-`)) {
            direct.add(row.channel);
        } else if (row.callerId === ext || row.callerId.includes(`<${ext}>`)) {
            byCallerId.add(row.channel);
        }
    }
    // A direct endpoint channel is authoritative for the extension. Only fall
    // back to CallerID matches when no direct channel exists, and never mix
    // the two sets: mixing can select an unrelated leg.
    return [...(direct.size ? direct : byCallerId)];
}

function matchPjsipChannel(lines, ext) {
    const candidates = findPjsipChannels(lines, ext);
    // Returning the first of several legs applies the volume to an arbitrary
    // call. Callers that need a subset must pass callId or channel identity.
    return candidates.length === 1 ? candidates[0] : null;
}

async function getChannelVariable(channel, variable) {
    const resp = await amiCommand([{
        Action: 'Getvar',
        Channel: channel,
        Variable: variable
    }]);
    const text = String(resp || '').replace(/\r/g, '');
    if (!/^Response:\s*Success/im.test(text)) return null;
    const match = text.match(/^Value:\s*(.*)$/im);
    return match ? match[1].trim() : null;
}

async function resolvePjsipChannelCandidates(candidates, { extension, callId, sipCallId, channel }, probe = getChannelVariable) {
    const ext = String(extension || '').trim();
    if (!/^[0-9]{2,6}$/.test(ext)) {
        return { success: false, code: 'INVALID_EXTENSION', error: 'Invalid extension format' };
    }
    if (!Array.isArray(candidates) || !candidates.length) {
        return { success: false, code: 'NOT_FOUND', error: 'No active channel found for extension ' + ext };
    }

    if (channel) {
        const requested = String(channel).trim();
        if (!candidates.includes(requested)) {
            return {
                success: false,
                code: 'NOT_FOUND',
                error: `Channel ${requested} is not an active PJSIP channel for extension ${ext}`
            };
        }
        return { success: true, channel: requested };
    }

    const rawCallId = callId === undefined || callId === null ? '' : String(callId).trim().toLowerCase();
    const rawSipCallId = sipCallId === undefined || sipCallId === null ? '' : String(sipCallId).trim().toLowerCase();
    // No identity is the legacy manual-volume path. It is only safe when there
    // is exactly one active leg; otherwise the request is ambiguous.
    if (!rawCallId && !rawSipCallId) {
        return candidates.length === 1
            ? { success: true, channel: candidates[0] }
            : {
                success: false,
                code: 'AMBIGUOUS',
                error: `Multiple active channels for extension ${ext}; callId or channel is required`
            };
    }

    let normalizedCallId = null;
    try {
        normalizedCallId = normalizeCallId(rawCallId).toLowerCase();
    } catch (_) {}

    const matched = [];
    let probeFailed = false;
    for (const candidate of candidates) {
        const identities = new Set();
        try {
            const callVar = await probe(candidate, 'SOKRAT_CALL_ID');
            if (callVar) identities.add(String(callVar).trim().toLowerCase());
            const sipCallVar = await probe(candidate, 'CHANNEL(pjsip,call-id)');
            if (sipCallVar) identities.add(String(sipCallVar).trim().toLowerCase());
            const linkedId = await probe(candidate, 'CHANNEL(linkedid)');
            if (linkedId) {
                identities.add(String(linkedId).trim().toLowerCase());
                try {
                    identities.add(normalizeCallId(String(linkedId).trim()).toLowerCase());
                } catch (_) {}
            }
        } catch (err) {
            // Never fall through to a different leg when identity cannot be
            // verified: a stale AGC request must not change a newer call.
            probeFailed = true;
            console.warn(`[push-gateway] channel identity probe failed on ${candidate}:`, err.message);
            continue;
        }
        if ((rawCallId && (identities.has(rawCallId) || (normalizedCallId && identities.has(normalizedCallId)))) ||
            (rawSipCallId && identities.has(rawSipCallId))) {
            matched.push(candidate);
        }
    }

    if (probeFailed) {
        return {
            success: false,
            code: 'AMI_UNAVAILABLE',
            error: `Unable to verify call identity for extension ${ext}`
        };
    }
    if (matched.length === 1) {
        return { success: true, channel: matched[0] };
    }
    if (matched.length > 1) {
        return {
            success: false,
            code: 'AMBIGUOUS',
            error: `Multiple active channels for extension ${ext} match callId; channel is required`
        };
    }
    return {
        success: false,
        code: 'NOT_FOUND',
        error: `No active channel for extension ${ext} matches callId`
    };
}

async function resolvePjsipChannel({ extension, callId, sipCallId, channel }) {
    const ext = String(extension || '').trim();
    if (!/^[0-9]{2,6}$/.test(ext)) {
        return { success: false, code: 'INVALID_EXTENSION', error: 'Invalid extension format' };
    }
    let candidates = [];
    try {
        const resp = await amiCommand([{ Action: 'Command', Command: 'core show channels concise' }]);
        candidates = findPjsipChannels((resp || '').split('\n'), ext);
    } catch (amiErr) {
        console.warn('[push-gateway] AMI core show channels concise notice:', amiErr.message);
        return { success: false, code: 'AMI_UNAVAILABLE', error: 'Unable to inspect active channels' };
    }
    return resolvePjsipChannelCandidates(candidates, { extension: ext, callId, sipCallId, channel });
}

async function setAsteriskChannelVolume({ extension, callId, sipCallId, channel, gainDb }) {
    const targetGain = dbToAsteriskVolume(gainDb);
    const resolved = await resolvePjsipChannel({ extension, callId, sipCallId, channel });
    if (!resolved.success) {
        return resolved;
    }
    const targetChannel = resolved.channel;

    if (!/^PJSIP\/[0-9]{2,6}-[0-9a-f]+$/i.test(targetChannel)) {
        return { success: false, error: 'Unexpected channel name format: ' + targetChannel };
    }

    // 2. Set variable VOLUME(RX) on target channel via Asterisk CLI:
    // Command in Asterisk 18: 'dialplan set chanvar <channel> <varname> <value>'
    try {
        const setResp = await amiCommand([{
            Action: 'Command',
            Command: `dialplan set chanvar ${targetChannel} VOLUME(RX) ${targetGain}`
        }]);

        if (/no such command|no such channel|response:\s*error/i.test(setResp)) {
            console.error(`[push-gateway] dialplan set chanvar rejected on ${targetChannel}:`, setResp);
            return { success: false, error: 'Asterisk rejected volume command: ' + setResp.trim() };
        }

        console.log(`[push-gateway] live volume applied on ${targetChannel}: VOLUME(RX)=${targetGain}`);
        return { success: true, channel: targetChannel, gainDb: targetGain, detail: setResp.trim() };
    } catch (setErr) {
        console.error(`[push-gateway] failed to set VOLUME(RX) on ${targetChannel}:`, setErr.message);
        return { success: false, error: 'AMI command error: ' + setErr.message };
    }
}

app.post('/api/call/volume', async (req, res) => {
    try {
        const { extension, callId, sipCallId, channel } = req.body || {};
        if (!extension && !callId) {
            return res.status(400).json({ success: false, error: 'extension or callId is required' });
        }
        const rawGain = req.body?.micGainDb !== undefined
            ? req.body.micGainDb
            : (req.body?.gainDb !== undefined ? req.body.gainDb : req.body?.gain);
        const gain = Math.max(GAIN_MIN_DB, Math.min(GAIN_MAX_DB, parseFloat(rawGain) || 0));
        const result = await setAsteriskChannelVolume({ extension, callId, sipCallId, channel, gainDb: gain });
        if (!result.success) {
            const status = result.code === 'AMBIGUOUS'
                ? 409
                : (result.code === 'INVALID_EXTENSION' ? 400 : 404);
            return res.status(status).json(result);
        }
        res.json(result);
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});
// ----------------------------------------------------------------------------
// Boot
// ----------------------------------------------------------------------------
async function start() {
    await reloadPushProviders();
    watchPushCredentials();
    app.listen(PORT, () => {
        console.log(`[Sokrat Push Gateway] listening on :${PORT}`);
        console.log(`[Sokrat Push Gateway] APNs=${apnsReady ? 'ON' : 'OFF'}  FCM=${fcmReady ? 'ON' : 'OFF'}`);
    });
}
module.exports = { app, buildCtx, androidCallMessage, CALL_PUSH_TTL_MS, CANCEL_PUSH_TTL_MS, dbConfig, normalizeCallId, tokenFingerprint, matchPjsipChannel, findPjsipChannels, parseConciseChannelLines, resolvePjsipChannel, resolvePjsipChannelCandidates, dbToAsteriskVolume,
    GAIN_MIN_DB, GAIN_MAX_DB,
    initializePush: reloadPushProviders, watchPushCredentials };

if (require.main === module) {
    start().catch((err) => {
        process.exit(1);
    });
}

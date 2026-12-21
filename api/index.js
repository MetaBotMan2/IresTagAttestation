const crypto = require('crypto');

const TITLE_ID = "1183DB";
const AUTH_HMAC_SECRET = "726c5d125d324b793eb0915378bf432389146c5cc1ef8af0aadfb38c03592d46";
const PLAYFAB_SECRET_KEY = "E51RUZOO17QAJHFRMCIX6OYFDTI3OFNNCU9F5N4NCQ1RBDHNE3";

// Discord Webhook Configuration
const DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/1584487025074249831/FI77EUfT0lYcp36R5zskLeWt4Q-nY-oxNByxStBesYnol4ttF5P6hGt3QokHDU5HuQiA";
const ENABLE_DISCORD_LOGGING = true; // Set to false to disable Discord webhooks

const MAX_CUSTOM_ID_LENGTH = 128;
const MIN_CUSTOM_ID_LENGTH = 8; // Minimum length for Custom ID
const MAX_GAME_VERSION_LENGTH = 64;
const REQUEST_TIMEOUT = 10000;

// Whitelist for bypassing Frida checks (Player IDs)
const FRIDA_WHITELIST = new Set([
    // Add whitelisted PlayFab IDs here
    // Example: "ABC123DEF456",
]);

// Blacklisted Custom IDs (banned devices)
const BLACKLISTED_CUSTOM_IDS = new Set([
    // Add banned device IDs here
    // Example: "banned-device-123",
]);

// Blacklisted PlayFab IDs (additional ban check)
const BLACKLISTED_PLAYFAB_IDS = new Set([
    // Add banned PlayFab IDs here
    // Example: "BANNED123",
]);

// Suspicious patterns in Custom IDs
const SUSPICIOUS_CUSTOM_ID_PATTERNS = [
    /^test/i,           // Starts with "test"
    /^demo/i,           // Starts with "demo"
    /emulator/i,        // Contains "emulator"
    /^0+$/,             // All zeros
    /^1+$/,             // All ones
    /(.)\1{10,}/,       // Same character repeated 10+ times
];

// Valid PlayFab ID format (alphanumeric, typically 16 characters)
const PLAYFAB_ID_REGEX = /^[A-F0-9]{16}$/i;

// Logging helper
function log(level, message, playerId = null, customId = null, extraData = {}) {
    const timestamp = new Date().toISOString();
    const logEntry = {
        timestamp,
        level,
        message,
        playerId: playerId || 'N/A',
        customId: customId || 'N/A',
        ...extraData
    };
    
    console.log(JSON.stringify(logEntry));
    return logEntry;
}

// Discord webhook helper with rich embeds
async function sendDiscordWebhook(title, description, fields = [], color = null, footer = null) {
    if (!ENABLE_DISCORD_LOGGING || !DISCORD_WEBHOOK_URL || DISCORD_WEBHOOK_URL.includes('YOUR_WEBHOOK')) {
        return; 
    }

    try {
        const embed = {
            title: title,
            description: description,
            color: color || 0x3498db, // Default blue
            fields: fields,
            timestamp: new Date().toISOString(),
            footer: footer || { text: `Title ID: ${TITLE_ID}` }
        };

        const payload = {
            username: "Auth System",
            avatar_url: "https://i.imgur.com/4M34hi2.png", // Optional: custom avatar
            embeds: [embed]
        };

        const response = await fetch(DISCORD_WEBHOOK_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
            signal: AbortSignal.timeout(5000)
        });

        if (!response.ok) {
            console.error('Discord webhook failed:', response.status);
        }
    } catch (error) {
        console.error('Discord webhook error:', error.message);
    }
}

// Discord notifications for specific events
async function notifyAuthSuccess(playerId, customId, gameVersion, isNewAccount, whitelisted) {
    const fields = [
        { name: "user Id", value: `\`${playerId}\``, inline: true },
        { name: "device Id", value: `\`${customId.substring(0, 20)}${customId.length > 20 ? '...' : ''}\``, inline: true },
        { name: "game version", value: `\`${gameVersion}\``, inline: true },
        { name: "new account", value: isNewAccount ? "✅ Yes" : "❌ No", inline: true },
        { name: "Whitelisted", value: whitelisted ? "✅ Yes" : "❌ No", inline: true },
        { name: "time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: true }
    ];

    await sendDiscordWebhook(
        "auth success",
        "a gorilla has successfully authed.",
        fields,
        0x2ecc71 // Green
    );
}

async function notifyAuthFailure(reason, playerId = null, customId = null, extraInfo = {}) {
    const fields = [
        { name: "❌ Reason", value: `\`${reason}\``, inline: false }
    ];

    if (playerId) {
        fields.push({ name: "user Id", value: `\`${playerId}\``, inline: true });
    }
    if (customId) {
        fields.push({ name: "device id", value: `\`${customId}\``, inline: true });
    }

    Object.entries(extraInfo).forEach(([key, value]) => {
        fields.push({ name: key, value: `\`${value}\``, inline: true });
    });

    fields.push({ name: "time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: false });

    await sendDiscordWebhook(
        "authentication failed",
        "an authed attempt has failed.",
        fields,
        0xe74c3c // Red
    );
}

async function notifyBan(playerId, customId, reason, expiration) {
    const fields = [
        { name: "user id", value: `\`${playerId}\``, inline: true },
        { name: "device id", value: `\`${customId}\``, inline: true },
        { name: "reason", value: `\`${reason}\``, inline: false },
        { name: "expiration", value: expiration ? `\`${expiration}\`` : "🔒 Permanent", inline: true },
        { name: "time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: true }
    ];

    await sendDiscordWebhook(
        "banned player attempt",
        "a banned player tried to authenticate.",
        fields,
        0x992d22 // Dark red
    );
}

async function notifySuspiciousActivity(type, playerId, customId, details) {
    const fields = [
        { name: "activity type", value: `\`${type}\``, inline: false },
        { name: "playfab id", value: playerId ? `\`${playerId}\`` : "N/A", inline: true },
        { name: "device Id", value: customId ? `\`${customId}\`` : "N/A", inline: true },
        { name: "details", value: `\`${details}\``, inline: false },
        { name: "time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: false }
    ];

    await sendDiscordWebhook(
        "Sus activity detected",
        "potentially sus activity has been detected.",
        fields,
        0xf39c12 // Orange
    );
}

async function notifyBlacklisted(type, identifier, customId) {
    const fields = [
        { name: "blacklist type", value: `\`${type}\``, inline: true },
        { name: "identifier", value: `\`${identifier}\``, inline: true },
        { name: "device id", value: customId ? `\`${customId}\`` : "N/A", inline: true },
        { name: "time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: false }
    ];

    await sendDiscordWebhook(
        "blacklisted Access Attempt",
        "a blacklisted entity attempted to authenticate.",
        fields,
        0x71368a // Purple
    );
}

function verifyHmac(customId, signature) {
    if (
        typeof signature !== 'string' ||
        !/^[a-f0-9]{64}$/i.test(signature)
    ) {
        return false;
    }
    const expected = crypto
        .createHmac('sha256', AUTH_HMAC_SECRET)
        .update(customId)
        .digest();
    const received = Buffer.from(signature, 'hex');
    return received.length === expected.length &&
        crypto.timingSafeEqual(expected, received);
}

function isValidCustomId(value) {
    return typeof value === 'string' && 
           value.length >= MIN_CUSTOM_ID_LENGTH && 
           value.length <= MAX_CUSTOM_ID_LENGTH && 
           /^[a-zA-Z0-9_-]+$/.test(value);
}

function isValidPlayFabId(value) {
    return typeof value === 'string' && PLAYFAB_ID_REGEX.test(value);
}

function isCustomIdSuspicious(customId) {
    for (const pattern of SUSPICIOUS_CUSTOM_ID_PATTERNS) {
        if (pattern.test(customId)) {
            return { suspicious: true, reason: `Matches pattern: ${pattern}` };
        }
    }
    return { suspicious: false };
}

function isCustomIdBlacklisted(customId) {
    return BLACKLISTED_CUSTOM_IDS.has(customId);
}

function isPlayFabIdBlacklisted(playFabId) {
    return BLACKLISTED_PLAYFAB_IDS.has(playFabId);
}

function sendBan(res, reason, expiration, playerId = null, customId = null) {
    log('WARN', 'Ban response sent', playerId, customId, { reason, expiration });
    
    // Send Discord notification
    notifyBan(playerId, customId, reason, expiration).catch(err => 
        console.error('Discord notification failed:', err)
    );
    
    return res.status(403).json({
        BanMessage: `YOU HAVE BEEN BANNED\nREASON: ${reason || 'Unknown'}`,
        BanExpirationTime: expiration || ''
    });
}

function getActiveBan(bans) {
    if (!Array.isArray(bans)) {
        return null;
    }
    const now = Date.now();
    return bans.find(ban => {
        if (!ban.Active) {
            return false;
        }
        if (!ban.Expires) {
            return true;
        }
        const expiration = Date.parse(ban.Expires);
        return !Number.isNaN(expiration) && expiration > now;
    }) || null;
}

async function playfabRequest(endpoint, body, secretKey) {
    const response = await fetch(
        `https://${TITLE_ID}.playfabapi.com/${endpoint}`,
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(secretKey ? {
                    'X-SecretKey': secretKey
                } : {})
            },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT)
        }
    );

    const data = await response.json();
    return {
        ok: response.ok,
        status: response.status,
        data
    };
}

function isWhitelisted(playerId) {
    return FRIDA_WHITELIST.has(playerId);
}

module.exports = async (req, res) => {
    const requestId = crypto.randomBytes(8).toString('hex');
    
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Request-Id', requestId);

    log('INFO', 'Authentication request received', null, null, { 
        requestId,
        ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress,
        userAgent: req.headers['user-agent']
    });

    if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        log('WARN', 'Invalid HTTP method', null, null, { requestId, method: req.method });
        return res.status(405).json({
            error: 'Method not allowed'
        });
    }

    if (!TITLE_ID || !AUTH_HMAC_SECRET || !PLAYFAB_SECRET_KEY) {
        log('ERROR', 'Server configuration missing', null, null, { requestId });
        return res.status(500).json({
            error: 'Authentication configuration missing'
        });
    }

    if (!req.headers['content-type'] || !req.headers['content-type'].toLowerCase().includes('application/json')) {
        log('WARN', 'Invalid content type', null, null, { 
            requestId,
            contentType: req.headers['content-type']
        });
        return res.status(415).json({
            error: 'Invalid content type'
        });
    }

    try {
        const body = req.body;

        if (!body || typeof body !== 'object' || Array.isArray(body)) {
            log('WARN', 'Invalid request body structure', null, null, { requestId });
            return res.status(400).json({
                error: 'Invalid request body'
            });
        }

        const {CustomId, AppId, Heh, GameVersion} = body;

        // Enhanced Custom ID validation
        if (!isValidCustomId(CustomId)) {
            log('WARN', 'Invalid Custom ID format', null, CustomId, { 
                requestId,
                length: CustomId?.length,
                hasCustomId: !!CustomId
            });
            
            notifyAuthFailure('Invalid Custom ID format', null, CustomId, {
                'Length': CustomId?.length || 0,
                'Min Required': MIN_CUSTOM_ID_LENGTH
            }).catch(console.error);
            
            return res.status(400).json({
                error: 'Invalid authentication fields'
            });
        }

        // Check if Custom ID is blacklisted
        if (isCustomIdBlacklisted(CustomId)) {
            log('WARN', 'Blacklisted Custom ID attempt', null, CustomId, { requestId });
            
            notifyBlacklisted('Custom ID', CustomId, CustomId).catch(console.error);
            
            return res.status(403).json({
                error: 'Device is not authorized'
            });
        }

        // Check for suspicious Custom ID patterns
        const suspiciousCheck = isCustomIdSuspicious(CustomId);
        if (suspiciousCheck.suspicious) {
            log('WARN', 'Suspicious Custom ID detected', null, CustomId, { 
                requestId,
                reason: suspiciousCheck.reason
            });
            
            notifySuspiciousActivity(
                'Suspicious Custom ID',
                null,
                CustomId,
                suspiciousCheck.reason
            ).catch(console.error);
            
            // Don't block, but log it
        }

        // Validate other fields
        if (typeof AppId !== 'string' || 
            typeof Heh !== 'string' || 
            typeof GameVersion !== 'string' || 
            GameVersion.length === 0 || 
            GameVersion.length > MAX_GAME_VERSION_LENGTH) {
            
            log('WARN', 'Invalid authentication fields', null, CustomId, { 
                requestId,
                hasAppId: !!AppId,
                hasHeh: !!Heh,
                hasGameVersion: !!GameVersion,
                gameVersionLength: GameVersion?.length
            });
            
            notifyAuthFailure('Invalid authentication fields', null, CustomId, {
                'Has AppId': !!AppId,
                'Has Heh': !!Heh,
                'Game Version Length': GameVersion?.length || 0
            }).catch(console.error);
            
            return res.status(400).json({
                error: 'Invalid authentication fields'
            });
        }

        log('INFO', 'Authentication fields validated', null, CustomId, {
            requestId,
            appId: AppId,
            gameVersion: GameVersion
        });

        if (AppId !== TITLE_ID) {
            log('WARN', 'Invalid application ID', null, CustomId, { 
                requestId,
                providedAppId: AppId,
                expectedAppId: TITLE_ID
            });
            
            notifyAuthFailure('Invalid Application ID', null, CustomId, {
                'Provided': AppId,
                'Expected': TITLE_ID
            }).catch(console.error);
            
            return res.status(403).json({
                error: 'Invalid application'
            });
        }

        if (!verifyHmac(CustomId, Heh)) {
            log('WARN', 'HMAC verification failed', null, CustomId, { requestId });
            
            notifyAuthFailure('HMAC Verification Failed', null, CustomId, {
                'Custom ID': CustomId
            }).catch(console.error);
            
            return res.status(403).json({
                error: 'Authentication signature rejected'
            });
        }

        log('INFO', 'HMAC verified successfully', null, CustomId, { requestId });

        const login = await playfabRequest(
            'Client/LoginWithCustomID',
            {
                TitleId: TITLE_ID,
                CustomId,
                CreateAccount: true,
                LoginTitlePlayerAccountEntity: true
            }
        );

        if (!login.ok) {
            const error = login.data || {};
            
            log('ERROR', 'PlayFab authentication failed', null, CustomId, {
                requestId,
                errorCode: error.errorCode,
                errorMessage: error.errorMessage
            });

            if (error.errorCode === 1002 || error.error === 'AccountBanned' || error.errorMessage === 'Account is banned') {
                return sendBan(
                    res,
                    error.errorMessage || 'Account banned',
                    '',
                    null,
                    CustomId
                );
            }

            notifyAuthFailure('PlayFab Authentication Failed', null, CustomId, {
                'Error Code': error.errorCode || 'N/A',
                'Error Message': error.errorMessage || 'Unknown'
            }).catch(console.error);

            return res.status(401).json({
                error: error.errorMessage || 'PlayFab authentication failed'
            });
        }

        const data = login.data.data;

        if (!data || typeof data.SessionTicket !== 'string' || !data.SessionTicket || typeof data.PlayFabId !== 'string' || !data.PlayFabId || !data.EntityToken || !data.EntityToken.Entity || !data.EntityToken.Entity.Id || !data.EntityToken.Entity.Type || !data.EntityToken.EntityToken) {
            log('ERROR', 'Invalid PlayFab response structure', null, CustomId, { requestId });
            
            notifyAuthFailure('Invalid PlayFab Response', null, CustomId, {
                'Has SessionTicket': !!data?.SessionTicket,
                'Has PlayFabId': !!data?.PlayFabId
            }).catch(console.error);
            
            return res.status(502).json({
                error: 'Invalid PlayFab authentication response'
            });
        }

        const playFabId = data.PlayFabId;

        // Validate PlayFab ID format
        if (!isValidPlayFabId(playFabId)) {
            log('ERROR', 'Invalid PlayFab ID format received', playFabId, CustomId, { 
                requestId,
                playFabId 
            });
            
            notifySuspiciousActivity(
                'Invalid PlayFab ID Format',
                playFabId,
                CustomId,
                `Received PlayFab ID: ${playFabId}`
            ).catch(console.error);
            
            return res.status(502).json({
                error: 'Invalid authentication response'
            });
        }

        // Check if PlayFab ID is blacklisted
        if (isPlayFabIdBlacklisted(playFabId)) {
            log('WARN', 'Blacklisted PlayFab ID attempt', playFabId, CustomId, { requestId });
            
            notifyBlacklisted('PlayFab ID', playFabId, CustomId).catch(console.error);
            
            return res.status(403).json({
                error: 'Account is not authorized'
            });
        }

        log('INFO', 'PlayFab authentication successful', playFabId, CustomId, {
            requestId,
            newAccount: data.NewlyCreated || false
        });

        const banCheck = await playfabRequest(
            'Server/GetUserBans',
            {
                PlayFabId: playFabId
            },
            PLAYFAB_SECRET_KEY
        );

        if (!banCheck.ok) {
            log('ERROR', 'Ban check failed', playFabId, CustomId, { requestId });
            return res.status(503).json({
                error: 'Unable to verify account status'
            });
        }

        const banData = banCheck.data.data;
        const activeBan = getActiveBan(banData?.BanData);

        if (activeBan) {
            log('WARN', 'Active ban found', playFabId, CustomId, {
                requestId,
                banReason: activeBan.Reason,
                banExpires: activeBan.Expires
            });
            return sendBan(
                res,
                activeBan.Reason || 'Unknown',
                activeBan.Expires || '',
                playFabId,
                CustomId
            );
        }

        // Check whitelist status
        const whitelisted = isWhitelisted(playFabId);
        
        log('INFO', 'Authentication completed successfully', playFabId, CustomId, {
            requestId,
            gameVersion: GameVersion,
            whitelisted,
            entityId: data.EntityToken.Entity.Id,
            newAccount: data.NewlyCreated || false
        });

        // Send Discord success notification
        notifyAuthSuccess(
            playFabId,
            CustomId,
            GameVersion,
            data.NewlyCreated || false,
            whitelisted
        ).catch(console.error);

        return res.status(200).json({
            SessionTicket: data.SessionTicket,
            PlayFabId: playFabId,
            EntityId: data.EntityToken.Entity.Id,
            EntityType: data.EntityToken.Entity.Type,
            EntityToken: data.EntityToken.EntityToken,
            GameVersion,
            FridaWhitelisted: whitelisted // Include whitelist status in response
        });

    } catch (error) {
        const timeout = error.name === 'TimeoutError' ||
            error.name === 'AbortError';
        
        log('ERROR', timeout ? 'Request timeout' : 'Internal error', null, null, {
            requestId,
            errorName: error.name,
            errorMessage: error.message,
            stack: error.stack
        });

        return res.status(timeout ? 504 : 500).json({
            error: timeout
                ? 'Authentication request timed out'
                : 'Internal authentication error'
        });
    }
};

const crypto = require('crypto');

const TITLE_ID = "1183DB";
const AUTH_HMAC_SECRET = "726c5d125d324b793eb0915378bf432389146c5cc1ef8af0aadfb38c03592d46";
const PLAYFAB_SECRET_KEY = "E51RUZOO17QAJHFRMCIX6OYFDTI3OFNNCU9F5N4NCQ1RBDHNE3";

// Game version configuration
const REQUIRED_GAME_VERSION = "1.0.0"; // Set your required game version here
const ALLOW_OLDER_VERSIONS = false; // Set to true to allow older versions

// Discord Webhook Configuration
const DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/1584743655997182096/6-lz10oC6N9swh1Zw3ZBpd8NjgQDcLTixM5p4PTQ2hHCiyv_ESggTqguALoaxwvkUiTY";
const ENABLE_DISCORD_LOGGING = true;

const MAX_CUSTOM_ID_LENGTH = 128;
const MAX_GAME_VERSION_LENGTH = 64;
const REQUEST_TIMEOUT = 10000;

// Whitelist for bypassing Frida checks (Player IDs)
const FRIDA_WHITELIST = new Set([
    // Add whitelisted PlayFab IDs here
]);

// Whitelist for bypassing HMAC verification (Custom IDs / Device IDs)
const HMAC_WHITELIST = new Set([
    // Add whitelisted Custom IDs here (device IDs)
    // Example: "abc123def456"
]);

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

// Discord webhook helper
async function sendDiscordWebhook(title, description, fields = [], color = null) {
    if (!ENABLE_DISCORD_LOGGING || !DISCORD_WEBHOOK_URL) {
        return;
    }

    try {
        const embed = {
            title: title,
            description: description,
            color: color || 0x3498db,
            fields: fields,
            timestamp: new Date().toISOString(),
            footer: { text: `Title ID: ${TITLE_ID}` }
        };

        const payload = {
            username: "Auth System",
            avatar_url: "https://i.imgur.com/4M34hi2.png",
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

// Discord notifications
async function notifyAuthSuccess(playerId, customId, gameVersion, isNewAccount, whitelisted) {
    const fields = [
        { name: "🆔 PlayFab ID", value: `\`${playerId}\``, inline: true },
        { name: "📱 Device ID", value: `\`${customId.substring(0, 20)}...\``, inline: true },
        { name: "🎮 Game Version", value: `\`${gameVersion}\``, inline: true },
        { name: "🆕 New Account", value: isNewAccount ? "✅ Yes" : "❌ No", inline: true },
        { name: "⭐ Whitelisted", value: whitelisted ? "✅ Yes" : "❌ No", inline: true },
        { name: "⏰ Time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: true }
    ];

    await sendDiscordWebhook(
        "✅ Authentication Success",
        "A player has successfully authenticated.",
        fields,
        0x2ecc71
    );
}

async function notifyAuthFailure(reason, playerId = null, customId = null) {
    const fields = [
        { name: "❌ Reason", value: `\`${reason}\``, inline: false }
    ];

    if (playerId) {
        fields.push({ name: "🆔 PlayFab ID", value: `\`${playerId}\``, inline: true });
    }
    if (customId) {
        fields.push({ name: "📱 Device ID", value: `\`${customId}\``, inline: true });
    }

    fields.push({ name: "⏰ Time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: false });

    await sendDiscordWebhook(
        "⚠️ Authentication Failed",
        "An authentication attempt has failed.",
        fields,
        0xe74c3c
    );
}

async function notifyBan(playerId, customId, reason, expiration) {
    const fields = [
        { name: "🆔 PlayFab ID", value: `\`${playerId || 'N/A'}\``, inline: true },
        { name: "📱 Device ID", value: `\`${customId || 'N/A'}\``, inline: true },
        { name: "📝 Reason", value: `\`${reason}\``, inline: false },
        { name: "⏳ Expiration", value: expiration ? `\`${expiration}\`` : "🔒 Permanent", inline: true },
        { name: "⏰ Time", value: `<t:${Math.floor(Date.now() / 1000)}:R>`, inline: true }
    ];

    await sendDiscordWebhook(
        "🚫 Banned Player Attempt",
        "A banned player tried to authenticate.",
        fields,
        0x992d22
    );
}

function verifyHmac(customId, signature) {
    if (typeof signature !== 'string' || !/^[a-f0-9]{128}$/i.test(signature)) {
        return false; // SHA-512 produces 128 hex characters
    }
    const expected = crypto
        .createHmac('sha512', AUTH_HMAC_SECRET) // Changed to sha512
        .update(customId)
        .digest();
    const received = Buffer.from(signature, 'hex');
    return received.length === expected.length &&
        crypto.timingSafeEqual(expected, received);
}

function isWhitelistedForHmac(customId) {
    return HMAC_WHITELIST.has(customId);
}

function compareVersions(v1, v2) {
    const parts1 = v1.split('.').map(Number);
    const parts2 = v2.split('.').map(Number);
    
    for (let i = 0; i < Math.max(parts1.length, parts2.length); i++) {
        const part1 = parts1[i] || 0;
        const part2 = parts2[i] || 0;
        
        if (part1 > part2) return 1;
        if (part1 < part2) return -1;
    }
    
    return 0;
}

function checkGameVersion(gameVersion) {
    if (!gameVersion || typeof gameVersion !== 'string') {
        return { valid: false, reason: 'Invalid game version format' };
    }
    
    const comparison = compareVersions(gameVersion, REQUIRED_GAME_VERSION);
    
    if (comparison === 0) {
        return { valid: true, reason: 'Version matches' };
    }
    
    if (comparison < 0) {
        // Client version is older
        if (ALLOW_OLDER_VERSIONS) {
            return { valid: true, reason: 'Older version allowed' };
        }
        return { 
            valid: false, 
            reason: `Version too old. Required: ${REQUIRED_GAME_VERSION}, Got: ${gameVersion}` 
        };
    }
    
    // Client version is newer (always allow)
    return { valid: true, reason: 'Newer version' };
}

function isValidCustomId(value) {
    return typeof value === 'string' && 
           value.length > 0 && 
           value.length <= MAX_CUSTOM_ID_LENGTH && 
           /^[a-zA-Z0-9_-]+$/.test(value);
}

function sendBan(res, reason, expiration, playerId = null, customId = null) {
    log('WARN', 'Ban response sent', playerId, customId, { reason, expiration });
    
    notifyBan(playerId, customId, reason, expiration).catch(err => 
        console.error('Discord notification failed:', err)
    );
    
    return res.status(403).json({
        BanMessage: `YOU HAVE BEEN BANNED\nREASON: ${reason || 'Unknown'}`,
        BanExpirationTime: expiration || ''
    });
}

function getActiveBan(bans) {
    if (!Array.isArray(bans) || bans.length === 0) {
        return null;
    }
    const now = Date.now();
    return bans.find(ban => {
        if (!ban || !ban.Active) {
            return false;
        }
        if (!ban.Expires) {
            return true; // Permanent ban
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
                ...(secretKey ? { 'X-SecretKey': secretKey } : {})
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

// MOTD Configuration
const MOTD_TEXT = "<color=blue>WELCOME TO ORIGINAL TAG BASEMENT!</color>";

// Cache for PlayFab catalog (refreshes every 5 minutes)
let catalogCache = {
    items: [],
    lastFetch: 0,
    cacheDuration: 5 * 60 * 1000 // 5 minutes
};

// Fetch catalog from PlayFab
async function fetchPlayFabCatalog() {
    const now = Date.now();
    
    // Return cached data if still valid
    if (catalogCache.items.length > 0 && (now - catalogCache.lastFetch) < catalogCache.cacheDuration) {
        return catalogCache.items;
    }
    
    try {
        const response = await playfabRequest(
            'Server/GetCatalogItems',
            {
                CatalogVersion: 'IAP' // Gorilla Tag uses 'IAP' catalog version
            },
            PLAYFAB_SECRET_KEY
        );
        
        if (response.ok && response.data && response.data.data) {
            const catalog = response.data.data.Catalog || [];
            const itemIds = catalog.map(item => item.ItemId);
            
            catalogCache.items = itemIds;
            catalogCache.lastFetch = now;
            
            console.log(`Fetched ${itemIds.length} items from PlayFab catalog`);
            return itemIds;
        } else {
            console.error('Failed to fetch PlayFab catalog:', response.data);
            return catalogCache.items; // Return old cache if available
        }
    } catch (error) {
        console.error('Error fetching PlayFab catalog:', error.message);
        return catalogCache.items; // Return old cache if available
    }
}

module.exports = async (req, res) => {
    const requestId = crypto.randomBytes(8).toString('hex');
    
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Request-Id', requestId);

    // Handle MOTD requests
    if (req.url === '/api/motd' || req.url?.startsWith('/api/motd')) {
        log('INFO', 'MOTD request received', null, null, { requestId });
        return res.status(200).json({ motd: MOTD_TEXT });
    }

    // Handle cosmetics list requests
    if (req.url === '/api/cosmetics' || req.url?.startsWith('/api/cosmetics')) {
        log('INFO', 'Cosmetics list request received', null, null, { requestId });
        
        try {
            const cosmetics = await fetchPlayFabCatalog();
            
            return res.status(200).json({ 
                cosmetics: cosmetics,
                count: cosmetics.length,
                message: "Cosmetics list from PlayFab catalog",
                cached: (Date.now() - catalogCache.lastFetch) < catalogCache.cacheDuration
            });
        } catch (error) {
            console.error('Error in cosmetics endpoint:', error.message);
            return res.status(500).json({ 
                error: 'Failed to fetch cosmetics catalog',
                cosmetics: []
            });
        }
    }

    // Handle bad name check requests
    if (req.url === '/api/CheckForBadName' || req.url?.startsWith('/api/CheckForBadName')) {
        if (req.method !== 'POST') {
            return res.status(405).json({ error: 'Method not allowed' });
        }

        try {
            const functionResult = req.body?.FunctionResult;
            if (!functionResult || !functionResult.name) {
                return res.status(400).json({ error: 'Invalid request: name required' });
            }

            const name = functionResult.name.toUpperCase();
            
            const bannedNames = [
                "KKK", "PENIS", "NIGG", "NEG", "NIGA", "MONKEYSLAVE", "SLAVE", "FAG",
                "NAGGI", "TRANNY", "QUEER", "KYS", "DICK", "PUSSY", "VAGINA", "BIGBLACKCOCK",
                "DILDO", "HITLER", "KKX", "XKK", "NIGA", "NIGE", "NIG", "NI6", "PORN",
                "JEW", "JAXX", "TTTPIG", "SEX", "COCK", "CUM", "FUCK", "PENIS", "DICK",
                "ELLIOT", "JMAN", "K9", "NIGGA", "TTTPIG", "NICKER", "NICKA",
                "REEL", "NII", "@here", "!", " ", "JMAN", "PPPTIG", "CLEANINGBOT", "JANITOR", "K9",
                "H4PKY", "MOSA", "NIGGER", "NIGGA", "IHATENIGGERS", "@everyone", "TTT", "FATE"
            ];

            const isBadName = bannedNames.includes(name);
            
            log(isBadName ? 'WARN' : 'INFO', 'Name check', null, null, { 
                requestId, 
                name: name,
                result: isBadName ? 'REJECTED' : 'APPROVED'
            });

            // Return 2 for bad name, 0 for good name (matching Python logic)
            return res.status(200).json({ 
                result: isBadName ? 2 : 0 
            });

        } catch (error) {
            log('ERROR', 'Error checking name', null, null, { 
                requestId,
                error: error.message
            });
            return res.status(500).json({ 
                error: 'Failed to check name',
                result: 0 // Default to allowing the name on error
            });
        }
    }

    log('INFO', 'Authentication request received', null, null, { 
        requestId,
        ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress,
        userAgent: req.headers['user-agent']
    });

    if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        log('WARN', 'Invalid HTTP method', null, null, { requestId, method: req.method });
        return res.status(405).json({ error: 'Method not allowed' });
    }

    if (!TITLE_ID || !AUTH_HMAC_SECRET || !PLAYFAB_SECRET_KEY) {
        log('ERROR', 'Server configuration missing', null, null, { requestId });
        return res.status(500).json({ error: 'Authentication configuration missing' });
    }

    if (!req.headers['content-type'] || !req.headers['content-type'].toLowerCase().includes('application/json')) {
        log('WARN', 'Invalid content type', null, null, { requestId, contentType: req.headers['content-type'] });
        return res.status(415).json({ error: 'Invalid content type' });
    }

    try {
        const body = req.body;

        if (!body || typeof body !== 'object' || Array.isArray(body)) {
            log('WARN', 'Invalid request body structure', null, null, { requestId });
            return res.status(400).json({ error: 'Invalid request body' });
        }

        const {CustomId, AppId, Heh, GameVersion} = body;

        if (!isValidCustomId(CustomId) || 
            typeof AppId !== 'string' || 
            typeof Heh !== 'string' || 
            typeof GameVersion !== 'string' || 
            GameVersion.length === 0 || 
            GameVersion.length > MAX_GAME_VERSION_LENGTH) {
            
            log('WARN', 'Invalid authentication fields', null, CustomId, { requestId });
            return res.status(400).json({ error: 'Invalid authentication fields' });
        }

        log('INFO', 'Authentication fields validated', null, CustomId, { requestId, appId: AppId, gameVersion: GameVersion });

        if (AppId !== TITLE_ID) {
            log('WARN', 'Invalid application ID', null, CustomId, { requestId, providedAppId: AppId });
            return res.status(403).json({ error: 'Invalid application' });
        }

        // Check game version
        const versionCheck = checkGameVersion(GameVersion);
        if (!versionCheck.valid) {
            log('WARN', 'Game version check failed', null, CustomId, { 
                requestId, 
                gameVersion: GameVersion,
                required: REQUIRED_GAME_VERSION,
                reason: versionCheck.reason
            });
            await notifyAuthFailure(`Version Mismatch: ${versionCheck.reason}`, null, CustomId);
            return res.status(403).json({ 
                error: 'Game version not supported',
                message: versionCheck.reason,
                requiredVersion: REQUIRED_GAME_VERSION,
                yourVersion: GameVersion
            });
        }

        log('INFO', 'Game version check passed', null, CustomId, { 
            requestId, 
            gameVersion: GameVersion,
            reason: versionCheck.reason
        });

        // Check if whitelisted for HMAC bypass
        const isHmacWhitelisted = isWhitelistedForHmac(CustomId);
        
        if (!isHmacWhitelisted && !verifyHmac(CustomId, Heh)) {
            log('WARN', 'HMAC verification failed', null, CustomId, { requestId });
            await notifyAuthFailure('HMAC Verification Failed', null, CustomId);
            return res.status(403).json({ error: 'Authentication signature rejected' });
        }

        if (isHmacWhitelisted) {
            log('INFO', 'HMAC verification bypassed (whitelisted)', null, CustomId, { requestId });
        } else {
            log('INFO', 'HMAC verified successfully', null, CustomId, { requestId });
        }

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

            if (error.errorCode === 1002 || error.error === 'AccountBanned') {
                return sendBan(res, error.errorMessage || 'Account banned', '', null, CustomId);
            }

            await notifyAuthFailure('PlayFab Authentication Failed', null, CustomId);
            return res.status(401).json({ error: error.errorMessage || 'PlayFab authentication failed' });
        }

        const data = login.data.data;

        if (!data || !data.SessionTicket || !data.PlayFabId || !data.EntityToken) {
            log('ERROR', 'Invalid PlayFab response structure', null, CustomId, { requestId });
            await notifyAuthFailure('Invalid PlayFab Response', null, CustomId);
            return res.status(502).json({ error: 'Invalid PlayFab authentication response' });
        }

        const playFabId = data.PlayFabId;

        log('INFO', 'PlayFab authentication successful', playFabId, CustomId, {
            requestId,
            newAccount: data.NewlyCreated || false
        });

        const banCheck = await playfabRequest(
            'Server/GetUserBans',
            { PlayFabId: playFabId },
            PLAYFAB_SECRET_KEY
        );

        // If ban check fails, skip it and continue (don't block user)
        if (banCheck.ok && banCheck.data && banCheck.data.data) {
            const banData = banCheck.data.data;
            const activeBan = getActiveBan(banData?.BanData);

            if (activeBan) {
                log('WARN', 'Active ban found', playFabId, CustomId, {
                    requestId,
                    banReason: activeBan.Reason,
                    banExpires: activeBan.Expires
                });
                return sendBan(res, activeBan.Reason || 'Violation of Terms of Service', activeBan.Expires || '', playFabId, CustomId);
            }
        } else {
            // Ban check failed, log it but don't block the user
            log('WARN', 'Ban check failed but allowing auth', playFabId, CustomId, { requestId });
        }

        const whitelisted = isWhitelisted(playFabId);
        const hmacWhitelisted = isHmacWhitelisted;
        
        log('INFO', 'Authentication completed successfully', playFabId, CustomId, {
            requestId,
            gameVersion: GameVersion,
            whitelisted,
            hmacWhitelisted,
            entityId: data.EntityToken.Entity.Id,
            newAccount: data.NewlyCreated || false
        });

        // Send Discord success notification
        await notifyAuthSuccess(
            playFabId,
            CustomId,
            GameVersion,
            data.NewlyCreated || false,
            whitelisted
        );

        return res.status(200).json({
            SessionTicket: data.SessionTicket,
            PlayFabId: playFabId,
            EntityId: data.EntityToken.Entity.Id,
            EntityType: data.EntityToken.Entity.Type,
            EntityToken: data.EntityToken.EntityToken,
            GameVersion,
            FridaWhitelisted: whitelisted,
            HmacWhitelisted: hmacWhitelisted
        });

    } catch (error) {
        const timeout = error.name === 'TimeoutError' || error.name === 'AbortError';
        
        log('ERROR', timeout ? 'Request timeout' : 'Internal error', null, null, {
            requestId,
            errorName: error.name,
            errorMessage: error.message
        });

        return res.status(timeout ? 504 : 500).json({
            error: timeout ? 'Authentication request timed out' : 'Internal authentication error'
        });
    }
};

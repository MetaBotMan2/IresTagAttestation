
const crypto = require('crypto');

const TITLE_ID = "1183DB";
const AUTH_HMAC_SECRET = "726c5d125d324b793eb0915378bf432389146c5cc1ef8af0aadfb38c03592d46";
const PLAYFAB_SECRET_KEY = "E51RUZOO17QAJHFRMCIX6OYFDTI3OFNNCU9F5N4NCQ1RBDHNE3";

const MAX_CUSTOM_ID_LENGTH = 128;
const MAX_GAME_VERSION_LENGTH = 64;
const REQUEST_TIMEOUT = 10000;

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
    return typeof value === 'string' && value.length > 0 && value.length <= MAX_CUSTOM_ID_LENGTH && /^[a-zA-Z0-9_-]+$/.test(value);
}

function sendBan(res, reason, expiration) {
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

module.exports = async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');

        return res.status(405).json({
            error: 'Method not allowed'
        });
    }

    if (!TITLE_ID || !AUTH_HMAC_SECRET || !PLAYFAB_SECRET_KEY) {
        return res.status(500).json({
            error: 'Authentication configuration missing'
        });
    }

    if (!req.headers['content-type'] || !req.headers['content-type'].toLowerCase().includes('application/json')) {
        return res.status(415).json({
            error: 'Invalid content type'
        });
    }

    try {
        const body = req.body;

        if (!body || typeof body !== 'object' || Array.isArray(body)) {
            return res.status(400).json({
                error: 'Invalid request body'
            });
        }

        const {CustomId, AppId, Heh, GameVersion} = body;

        if (!isValidCustomId(CustomId) || typeof AppId !== 'string' || typeof Heh !== 'string' || typeof GameVersion !== 'string' || GameVersion.length === 0 || GameVersion.length > MAX_GAME_VERSION_LENGTH) {
            return res.status(400).json({
                error: 'Invalid authentication fields'
            });
        }

        if (AppId !== TITLE_ID) {
            return res.status(403).json({
                error: 'Invalid application'
            });
        }

        if (!verifyHmac(CustomId, Heh)) {
            return res.status(403).json({
                error: 'Authentication signature rejected'
            });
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

            if (error.errorCode === 1002 || error.error === 'AccountBanned' || error.errorMessage === 'Account is banned') {
                return sendBan(
                    res,
                    error.errorMessage || 'Account banned',
                    ''
                );
            }

            return res.status(401).json({
                error: error.errorMessage || 'PlayFab authentication failed'
            });
        }

        const data = login.data.data;

        if (!data || typeof data.SessionTicket !== 'string' || !data.SessionTicket || typeof data.PlayFabId !== 'string' || !data.PlayFabId || !data.EntityToken || !data.EntityToken.Entity || !data.EntityToken.Entity.Id || !data.EntityToken.Entity.Type || !data.EntityToken.EntityToken) {
            return res.status(502).json({
                error: 'Invalid PlayFab authentication response'
            });
        }

        const banCheck = await playfabRequest(
            'Server/GetUserBans',
            {
                PlayFabId: data.PlayFabId
            },
            PLAYFAB_SECRET_KEY
        );

        if (!banCheck.ok) {
            return res.status(503).json({
                error: 'Unable to verify account status'
            });
        }

        const banData = banCheck.data.data;
        const activeBan = getActiveBan(banData?.BanData);

        if (activeBan) {
            return sendBan(
                res,
                activeBan.Reason || 'Unknown',
                activeBan.Expires || ''
            );
        }

        return res.status(200).json({
            SessionTicket: data.SessionTicket,
            PlayFabId: data.PlayFabId,
            EntityId: data.EntityToken.Entity.Id,
            EntityType: data.EntityToken.Entity.Type,
            EntityToken: data.EntityToken.EntityToken,
            GameVersion
        });

    } catch (error) {
        const timeout = error.name === 'TimeoutError' ||
            error.name === 'AbortError';

        return res.status(timeout ? 504 : 500).json({
            error: timeout
                ? 'Authentication request timed out'
                : 'Internal authentication error'
        });
    }
};

import * as crypto from 'node:crypto';
import fs from 'fs';
import path from 'path';

const STATE_VERSION = 1;
const DEFAULT_STATE_FILE = 'accounts.json';
const LEGACY_USER_ID_FILE = 'user_id';

export interface StoredAccount {
    rp: string;
    username: string;
    threshold: number;
    dhS: string;
    dhSS: string;
    dhSU: string;
    dhSSU: string;
    createdAt: string;
}

export interface AccountState {
    version: typeof STATE_VERSION;
    idp: string;
    userId: string | null;
    accounts: StoredAccount[];
}

export function getStateFilePath(): string {
    return process.env.UPPIT_STATE_FILE || DEFAULT_STATE_FILE;
}

function readLegacyUserId(): string | null {
    try {
        const userId = fs.readFileSync(LEGACY_USER_ID_FILE, 'utf8').trim();
        return userId.length > 0 ? userId : null;
    } catch {
        return null;
    }
}

function isStoredAccount(value: unknown): value is StoredAccount {
    if (typeof value !== 'object' || value === null) {
        return false;
    }

    const account = value as Partial<StoredAccount>;
    return typeof account.rp === 'string'
        && typeof account.username === 'string'
        && typeof account.threshold === 'number'
        && typeof account.dhS === 'string'
        && typeof account.dhSS === 'string'
        && typeof account.dhSU === 'string'
        && typeof account.dhSSU === 'string'
        && typeof account.createdAt === 'string';
}

function parseState(raw: string, filePath: string): AccountState {
    let parsed: unknown;
    try {
        parsed = JSON.parse(raw);
    } catch {
        throw new Error(`State file is not valid JSON: ${filePath}`);
    }

    if (typeof parsed !== 'object' || parsed === null) {
        throw new Error(`State file has an invalid structure: ${filePath}`);
    }

    const candidate = parsed as Partial<AccountState>;
    if (candidate.version !== STATE_VERSION) {
        throw new Error(`Unsupported state file version: ${filePath}`);
    }
    if (typeof candidate.idp !== 'string') {
        throw new Error(`State file is missing the idp field: ${filePath}`);
    }
    if (candidate.userId !== null && typeof candidate.userId !== 'string') {
        throw new Error(`State file has an invalid userId field: ${filePath}`);
    }
    if (!Array.isArray(candidate.accounts) || !candidate.accounts.every(isStoredAccount)) {
        throw new Error(`State file has invalid accounts: ${filePath}`);
    }

    return {
        version: STATE_VERSION,
        idp: candidate.idp,
        userId: candidate.userId,
        accounts: candidate.accounts,
    };
}

export function loadState(idp: string): AccountState {
    const filePath = getStateFilePath();
    let raw: string;

    try {
        raw = fs.readFileSync(filePath, 'utf8');
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
            throw error;
        }

        return {
            version: STATE_VERSION,
            idp,
            userId: readLegacyUserId(),
            accounts: [],
        };
    }

    const state = parseState(raw, filePath);
    state.idp = idp;
    return state;
}

export function saveState(state: AccountState): void {
    const filePath = getStateFilePath();
    const tempPath = path.join(
        path.dirname(filePath),
        `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`,
    );

    let fd: number | undefined;
    try {
        fd = fs.openSync(tempPath, 'wx', 0o600);
        fs.fchmodSync(fd, 0o600);
        fs.writeFileSync(fd, JSON.stringify(state, null, 2) + '\n', 'utf8');
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = undefined;

        fs.renameSync(tempPath, filePath);
    } catch (error) {
        if (fd !== undefined) {
            try {
                fs.closeSync(fd);
            } catch {
            }
        }
        try {
            fs.unlinkSync(tempPath);
        } catch {
        }

        throw error;
    }
}

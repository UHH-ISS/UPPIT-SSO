import axios from 'axios';

export function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}

export function shouldRetryRequest(error: any): boolean {
    return !error.response || error.response.status >= 500;
}

export async function postWithRetry(url: string, data: any, headers: Record<string, string>, label: string) {
    for (let attempt = 1; attempt <= 30; attempt++) {
        try {
            return await axios.post(url, data, {headers});
        } catch (error: any) {
            if (attempt === 30 || !shouldRetryRequest(error)) {
                throw error;
            }

            console.log(`${label} is not reachable yet, retrying...`);
            await sleep(1000);
        }
    }

    throw new Error(`${label} is not reachable`);
}

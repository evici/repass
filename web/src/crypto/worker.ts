// File worker: encrypts and uploads, or downloads and decrypts, one file, so
// large files stay off the page's thread and memory (R8.7). The caller
// terminates it afterwards.
import { ApiError } from '../api';
import { downloadFile, uploadFile, wholePercents } from '../files';
import { EnvelopeError, type Keys, streamSize } from './envelope';

export type FileJob =
    | { op: 'upload'; keys: Keys; file: Blob; id: string; token: string }
    | { op: 'download'; keys: Keys; id: string; token: string; size: number }; // size once decrypted

export type JobError =
    | { api: { status: number; code: string } }
    | { envelope: EnvelopeError['kind'] }
    | { other: string };

export type FileMessage =
    | { type: 'progress'; done: number }
    | { type: 'done'; blob?: Blob }
    | { type: 'error'; error: JobError };

const post = (m: FileMessage) => self.postMessage(m);

self.onmessage = async (e: MessageEvent<FileJob>) => {
    const job = e.data;
    const total = job.op === 'upload' ? streamSize(job.file.size) : job.size;
    const onProgress = wholePercents(total, (done) => post({ type: 'progress', done }));
    try {
        if (job.op === 'upload') {
            await uploadFile(job.keys, job.file, job.id, job.token, onProgress);
            post({ type: 'done' });
        } else {
            const blob = await downloadFile(job.keys, job.id, job.token, onProgress);
            post({ type: 'done', blob });
        }
    } catch (err) {
        if (err instanceof ApiError)
            post({ type: 'error', error: { api: { status: err.status, code: err.code } } });
        else if (err instanceof EnvelopeError)
            post({ type: 'error', error: { envelope: err.kind } });
        else post({ type: 'error', error: { other: String(err) } });
    }
};

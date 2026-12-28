import { type KeyboardEvent, useRef } from 'react';

type FormKeyEvent = KeyboardEvent<HTMLFormElement>;

/**
 * A form's onKeyDown: one press of Enter acts once, however long it is held.
 * The focus can return to a field after a failed submit while the key is still
 * down, and its repeats would submit again. Only a press that began as a new
 * line in a textarea repeats.
 */
export function useIgnoreHeldEnter() {
    const addsLines = useRef(false); // whether the current press began as a new line
    return (e: FormKeyEvent) => {
        if (e.key !== 'Enter') return;
        const newLine = e.target instanceof HTMLTextAreaElement && !e.ctrlKey && !e.metaKey;
        if (!e.repeat) addsLines.current = newLine;
        else if (!newLine || !addsLines.current) e.preventDefault();
    };
}

/** useIgnoreHeldEnter, and Ctrl+Enter or ⌘+Enter submits, also from a textarea. */
export function useSubmitOnCtrlEnter() {
    const ignoreHeldEnter = useIgnoreHeldEnter();
    return (e: FormKeyEvent) => {
        ignoreHeldEnter(e);
        if (e.key === 'Enter' && !e.repeat && (e.ctrlKey || e.metaKey)) {
            e.preventDefault();
            e.currentTarget.requestSubmit();
        }
    };
}

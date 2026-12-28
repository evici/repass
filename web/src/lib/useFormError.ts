import { useEffect, useState } from 'react';

const ERROR_ID = 'form-error';

/**
 * A form's error message. An error caused by one field moves focus there, so
 * the keyboard and screen readers land on what to correct.
 */
export function useFormError() {
    const [error, setError] = useState<{
        message: string;
        field?: string;
        aboutFile: boolean;
    } | null>(null);
    useEffect(() => {
        if (error?.field) document.getElementById(error.field)?.focus();
    }, [error]);
    return {
        /** Props for the ErrorAlert, or null without an error. */
        error: error && { id: ERROR_ID, message: error.message },
        /** Shows an error. aboutFile: it no longer applies once the chosen file changes. */
        fail: (message: string, field?: string, aboutFile = false) =>
            setError({ message, field, aboutFile }),
        clear: () => setError(null),
        /** Clears the error only if it was about the chosen file. */
        clearAboutFile: () => setError((e) => (e?.aboutFile ? null : e)),
        /** Ties the field with this id to its error and to its hint, by the hint's id. */
        describe: (field: string, hint?: string) => {
            const invalid = error?.field === field;
            return {
                'aria-invalid': invalid || undefined,
                'aria-describedby':
                    [invalid && ERROR_ID, hint].filter(Boolean).join(' ') || undefined,
            };
        },
    };
}

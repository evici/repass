-- The requester's login email when they asked to be told about the answer;
-- cleared once the notification is handed over.
ALTER TABLE requests ADD COLUMN notify_email TEXT NOT NULL DEFAULT '';

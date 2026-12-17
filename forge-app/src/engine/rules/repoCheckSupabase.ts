/** Supabase migration files: the only part of the full Supabase module that the auth-config rules need. */
const MIGRATION_PATH = /(?:^|\/)supabase\/(?:migrations\/[\w.-]+\.sql|schema\.sql)$/i;
export const isMigrationPath = (p: string) => MIGRATION_PATH.test(p);

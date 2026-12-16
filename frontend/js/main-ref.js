import { api } from './lib/api.js';
import { session } from './lib/state.js';

/** Reference classes (transaction types, legal forms) used by forms and filters. */
export async function loadReference() {
  try {
    session.reference = await api.get('/api/reference');
  } catch {
    session.reference = { transaction_types: [], legal_forms: [] };
  }
}

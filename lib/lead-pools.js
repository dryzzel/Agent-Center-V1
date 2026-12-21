const EXCLUDED_DISPOSITIONS = ['Sale', 'Do Not Call', 'Disconnected', 'DNC', 'DC'];
export const CALLBACK_LIST = 'callback';

// Exclude callbacks before grouping so they cannot displace another list's lead.
export const duplicateCandidates = { listName: { $ne: CALLBACK_LIST } };

// This predicate is only used by the admin Lead Management listing.
export function leadPoolFilter(pool = 'all') {
  if (!['regular', 'excluded', 'all'].includes(pool)) {
    throw new TypeError('Invalid pool. Use regular, excluded, or all.');
  }
  if (pool === 'all') return {};
  const matches = [
    { DISPOSITION: { $in: EXCLUDED_DISPOSITIONS } },
    { 'history.disposition': { $in: EXCLUDED_DISPOSITIONS } }
  ];
  return pool === 'excluded' ? { $or: matches } : { $nor: matches };
}

// Preserve an unrecorded excluded disposition in the same atomic write that
// replaces it. In particular, legacy leads may have no history yet.
export function leadUpdateWithHistory(fields, entry = null) {
  const history = { $cond: [{ $isArray: '$history' }, '$history', []] };
  const preservedHistory = {
    $cond: [
      {
        $and: [
          { $in: ['$DISPOSITION', EXCLUDED_DISPOSITIONS] },
          {
            $not: [{ $in: ['$DISPOSITION', {
              $map: { input: history, as: 'event', in: '$$event.disposition' }
            }] }]
          }
        ]
      },
      [{
        action: 'Preserved Disposition',
        disposition: '$DISPOSITION',
        note: 'Existing disposition preserved before update',
        agentId: { $ifNull: ['$assignedTo', null] },
        timestamp: { $ifNull: ['$Timestamp', new Date().toISOString()] }
      }],
      []
    ]
  };
  const setFields = {};
  for (const [key, value] of Object.entries(fields)) {
    // History is an audit trail, never a client-supplied replacement. Literal
    // values also prevent names/notes starting with '$' becoming expressions.
    if (key !== '_id' && key !== 'history' && !key.startsWith('history.')) {
      setFields[key] = { $literal: value };
    }
  }
  setFields.history = {
    $concatArrays: [history, preservedHistory, { $literal: entry ? [entry] : [] }]
  };
  return [{ $set: setFields }];
}

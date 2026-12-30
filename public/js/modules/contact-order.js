// Both importers let MongoDB generate ObjectIds. The first four bytes store
// creation time in seconds. Timestamp instead changes with calls and assignments.
function creationKey(row) {
    return typeof row._id === 'string' && /^[\da-f]{24}$/i.test(row._id)
        ? row._id.toLowerCase() : null;
}

const dateFormat = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

export function dateAdded(row) {
    const key = creationKey(row);
    return key ? dateFormat.format(parseInt(key.slice(0, 8), 16) * 1000) : '';
}

export function orderByDateAdded(rows, order) {
    if (order !== 'oldest' && order !== 'newest') return rows;
    const direction = order === 'oldest' ? 1 : -1;
    return rows.map(row => ({ row, key: creationKey(row) }))
        .sort((a, b) => {
            if (a.key === b.key) return 0;
            if (!a.key) return 1;
            if (!b.key) return -1;
            // The ObjectId counter breaks ties within a single upload.
            return a.key < b.key ? -direction : direction;
        })
        .map(item => item.row);
}

import { ObjectId } from 'mongodb';
import { leadPoolFilter, leadUpdateWithHistory } from './lead-pools.js';

export function leadSelection(filters) {
  for (const [key, value] of Object.entries(filters)) {
    if (key === 'disposition' && Array.isArray(value) && value.every(item => typeof item === 'string')) continue;
    if (typeof value !== 'string') throw new TypeError('Invalid filter value.');
  }
  const { disposition, assignedTo, product, sortBy, sortOrder, startDate, endDate, search, listName, prevCompany, customId, language } = filters;
  const pool = leadPoolFilter(filters.pool);
  const query = Object.keys(pool).length ? { $and: [pool] } : {};

  if (disposition) {
    let dispos = Array.isArray(disposition) ? disposition : [disposition];
    // Map 'N/A' to null to find leads without disposition
    dispos = dispos.map(d => d === 'N/A' ? null : d);
    query.DISPOSITION = { $in: dispos };
  }

  if (assignedTo) {
    if (assignedTo === 'unassigned') {
      query.assignedTo = null;
    } else if (ObjectId.isValid(assignedTo)) {
      query.assignedTo = new ObjectId(assignedTo);
    } else {
      throw new TypeError('Invalid agent filter.');
    }
  }
  if (product) query.Product = product;
  if (listName) query.listName = listName;
  // Use $expr to safely query "Prev. Company"
  if (prevCompany) {
    query.$expr = {
      $eq: [{ $getField: { field: "Prev. Company", input: "$$ROOT" } }, { $literal: prevCompany }]
    };
  }
  if (customId) query.customId = customId;
  if (language) query.language = language;

  // Date Range Filter
  if (startDate || endDate) {
    query.Timestamp = {};
    if (startDate) {
      const start = new Date(startDate);
      query.Timestamp.$gte = start.toISOString();
    }
    if (endDate) {
      const end = new Date(endDate);
      end.setUTCHours(23, 59, 59, 999);
      query.Timestamp.$lte = end.toISOString();
    }
  }

  // Search Filter (Name or Phone)
  if (search) {
    const searchRegex = { $regex: search, $options: 'i' };
    query.$or = [
      { Name: searchRegex },
      { Phone: searchRegex }
    ];
  }

  const direction = sortBy === 'date' && sortOrder === 'asc' ? 1 : -1;
  // Rows from a single upload often share a timestamp. Keep page and batch order identical.
  return { query, sortOptions: { Timestamp: direction, _id: direction } };
}

export function assignmentUpdate(assignedTo) {
  return leadUpdateWithHistory({
    assignedTo,
    DISPOSITION: null,
    notes: null,
    callback: null,
    language: null,
    Timestamp: new Date().toISOString()
  });
}

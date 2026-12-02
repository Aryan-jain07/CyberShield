'use strict';

const { apiError } = require('./http');

const DEFAULT_PAGE_SIZE = 25;
const MAX_PAGE_SIZE = 100;

function parsePagination(query) {
  if (query.page === undefined && query.page_size === undefined) return null;
  const page = query.page === undefined ? 1 : Number(query.page);
  const pageSize = query.page_size === undefined ? DEFAULT_PAGE_SIZE : Number(query.page_size);
  if (!Number.isSafeInteger(page) || page < 1) throw apiError(400, 'page must be a positive integer.');
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > MAX_PAGE_SIZE) {
    throw apiError(400, `page_size must be an integer between 1 and ${MAX_PAGE_SIZE}.`);
  }
  const offset = (page - 1) * pageSize;
  if (!Number.isSafeInteger(offset)) throw apiError(400, 'page is too large.');
  return { page, pageSize, offset };
}

function paginationMetadata(page, pageSize, total) {
  return {
    page,
    page_size: pageSize,
    total,
    page_count: Math.ceil(total / pageSize)
  };
}

module.exports = { DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, parsePagination, paginationMetadata };

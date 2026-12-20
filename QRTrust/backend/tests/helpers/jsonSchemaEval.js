'use strict';

/**
 * Minimal evaluator for the MongoDB $jsonSchema SUBSET used by
 * models/mongoSchemas.js: bsonType, enum, required, properties,
 * additionalProperties:false, minimum/maximum/exclusiveMaximum,
 * minLength/maxLength, pattern, minItems/maxItems, items, anyOf, allOf.
 *
 * Test-only. It lets the MongoDB validation layer be exercised without a
 * running mongod. It is NOT a substitute for the real server; see report.
 */

const FAKE_OID = '__objectId__';
const objectIdStub = () => ({ _bsontype: 'ObjectId', [FAKE_OID]: true });

function bsonTypesOf(v) {
  if (v === null) return ['null'];
  if (v && v[FAKE_OID]) return ['objectId'];
  if (v instanceof Date) return ['date'];
  if (Array.isArray(v)) return ['array'];
  switch (typeof v) {
    case 'string': return ['string'];
    case 'boolean': return ['bool'];
    case 'number': return Number.isInteger(v) ? ['int'] : ['double'];
    case 'object': return ['object'];
    default: return ['undefined'];
  }
}

function validate(schema, value) {
  if (schema.bsonType) {
    const want = Array.isArray(schema.bsonType) ? schema.bsonType : [schema.bsonType];
    if (!bsonTypesOf(value).some((t) => want.includes(t))) return false;
  }
  if (schema.enum && !schema.enum.includes(value)) return false;

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) return false;
    if (schema.maximum !== undefined) {
      if (schema.exclusiveMaximum ? value >= schema.maximum : value > schema.maximum) return false;
    }
  }
  if (typeof value === 'string') {
    const len = [...value].length;
    if (schema.maxLength !== undefined && len > schema.maxLength) return false;
    if (schema.minLength !== undefined && len < schema.minLength) return false;
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) return false;
  }
  if (Array.isArray(value)) {
    if (schema.maxItems !== undefined && value.length > schema.maxItems) return false;
    if (schema.minItems !== undefined && value.length < schema.minItems) return false;
    if (schema.items && !value.every((v) => validate(schema.items, v))) return false;
  }
  if (value && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Date) && !value[FAKE_OID]) {
    if (schema.required && !schema.required.every((k) => Object.prototype.hasOwnProperty.call(value, k))) return false;
    if (schema.properties) {
      for (const [k, sub] of Object.entries(schema.properties)) {
        if (Object.prototype.hasOwnProperty.call(value, k) && !validate(sub, value[k])) return false;
      }
      if (schema.additionalProperties === false) {
        if (!Object.keys(value).every((k) => Object.prototype.hasOwnProperty.call(schema.properties, k))) return false;
      }
    }
  }
  if (schema.anyOf && !schema.anyOf.some((s) => validate(s, value))) return false;
  if (schema.allOf && !schema.allOf.every((s) => validate(s, value))) return false;
  return true;
}

module.exports = { validate, objectIdStub };

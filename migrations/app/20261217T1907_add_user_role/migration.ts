#!/usr/bin/env -S node
import type { Contract as End } from '../../snapshots/3c61793722eb5851624977db573686c6d52f71c63cdc14e728b52538dff33a34/contract';
import endContract from '../../snapshots/3c61793722eb5851624977db573686c6d52f71c63cdc14e728b52538dff33a34/contract.json' with { type: 'json' };
import type { Contract as Start } from '../../snapshots/d5f32da8b0b8b500080d7e16f9a666345a470e94dcca529770d0095542b3bd6d/contract';
import startContract from '../../snapshots/d5f32da8b0b8b500080d7e16f9a666345a470e94dcca529770d0095542b3bd6d/contract.json' with { type: 'json' };
import { Migration, MigrationCLI, col, lit } from '@prisma/orm-postgres/migration';

export default class M extends Migration<Start, End> {
  override readonly startContractJson = startContract;
  override readonly endContractJson = endContract;

  override get operations() {
    return [
      this.createNativeEnumType({ schema: 'public', typeName: 'Role', members: ['USER', 'ADMIN'] }),
      this.addColumn({
        schema: 'public',
        table: 'users',
        column: col('role', '"Role"', {
          notNull: true,
          default: lit('USER'),
          codecRef: { codecId: 'pg/enum@1', typeParams: { typeName: 'Role' } },
        }),
      }),
    ];
  }
}

MigrationCLI.run(import.meta.url, M);

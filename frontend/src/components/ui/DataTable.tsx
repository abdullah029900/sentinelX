import { useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight } from 'lucide-react';

export interface Column<T> {
  key: string;
  header: string;
  render?: (row: T) => ReactNode;
  sortable?: boolean;
  className?: string;
}

interface DataTableProps<T> {
  rows: T[];
  columns: Column<T>[];
  rowKey: (row: T) => string | number;
  loading?: boolean;
  page?: number;
  pages?: number;
  total?: number;
  onPageChange?: (page: number) => void;
  empty?: ReactNode;
  initialSort?: { key: string; dir: 'asc' | 'desc' };
  onSort?: (key: string, dir: 'asc' | 'desc') => void;
  dense?: boolean;
}

export function DataTable<T>({
  rows, columns, rowKey, loading, page = 1, pages = 1, total,
  onPageChange, empty, initialSort, onSort, dense,
}: DataTableProps<T>) {
  const [sort, setSort] = useState(initialSort ?? null);

  const handleSort = (key: string) => {
    const nextDir: 'asc' | 'desc' = sort?.key === key && sort.dir === 'asc' ? 'desc' : 'asc';
    setSort({ key, dir: nextDir });
    onSort?.(key, nextDir);
  };

  const pad = dense ? 'py-1.5' : 'py-2.5';

  return (
    <div className="overflow-hidden rounded-lg border border-border/70">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-border/70 bg-bg-secondary">
              {columns.map((c) => (
                <th key={c.key} className={`${pad} px-4 font-medium text-txt-secondary`}>
                  {c.sortable !== false ? (
                    <button
                      onClick={() => handleSort(c.key)}
                      className={`inline-flex items-center gap-1.5 transition-colors hover:text-txt-primary ${sort?.key === c.key ? 'text-accent' : ''}`}
                    >
                      {c.header}
                      {sort?.key === c.key && (sort.dir === 'asc'
                        ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
                    </button>
                  ) : c.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              Array.from({ length: 6 }).map((_, i) => (
                <tr key={i} className="border-b border-border/40 last:border-0">
                  {columns.map((c) => (
                    <td key={c.key} className={`${pad} px-4`}>
                      <div className="h-3.5 w-full max-w-[160px] animate-pulse rounded bg-card-elevated" />
                    </td>
                  ))}
                </tr>
              ))
            ) : rows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="px-4">{empty ?? null}</td>
              </tr>
            ) : (
              rows.map((row) => (
                <tr
                  key={rowKey(row)}
                  className="border-b border-border/40 transition-colors last:border-0 hover:bg-card-elevated/50"
                >
                  {columns.map((c) => (
                    <td key={c.key} className={`${pad} px-4 text-txt-primary ${c.className ?? ''}`}>
                      {c.render ? c.render(row) : String((row as any)[c.key] ?? '—')}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {(pages > 1 || total !== undefined) && (
        <div className="flex items-center justify-between border-t border-border/70 bg-bg-secondary px-4 py-2">
          <span className="text-xs text-txt-muted">
            {total !== undefined ? `${total} record${total === 1 ? '' : 's'}` : ''}
          </span>
          {pages > 1 && (
            <div className="flex items-center gap-1.5">
              <button
                disabled={page <= 1}
                onClick={() => onPageChange?.(page - 1)}
                className="rounded border border-border p-1 text-txt-secondary disabled:opacity-30 hover:border-txt-muted"
              >
                <ChevronLeft size={14} />
              </button>
              <span className="tabular px-1 text-xs text-txt-secondary">{page} / {pages}</span>
              <button
                disabled={page >= pages}
                onClick={() => onPageChange?.(page + 1)}
                className="rounded border border-border p-1 text-txt-secondary disabled:opacity-30 hover:border-txt-muted"
              >
                <ChevronRight size={14} />
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

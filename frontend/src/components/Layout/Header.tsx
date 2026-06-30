import { useState, useCallback } from 'react';
import { Shield, Github, FileDown, Loader2, Check } from 'lucide-react';
import type { AppView } from '../../types';

interface HeaderProps {
  view: AppView;
  filename?: string;
  fileId?: string | null;
  onReset: () => void;
}

export default function Header({ view, filename, fileId, onReset }: HeaderProps) {
  const [pdfState, setPdfState] = useState<'idle' | 'loading' | 'done'>('idle');

  const handleExportPDF = useCallback(async () => {
    if (!fileId || pdfState === 'loading') return;

    setPdfState('loading');
    try {
      const base = import.meta.env.VITE_API_BASE_URL || '';
      const res = await fetch(`${base}/api/dashboard/${fileId}/export/pdf`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `security_report_${filename?.replace(/\.\w+$/, '') || 'analysis'}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setPdfState('done');
      setTimeout(() => setPdfState('idle'), 2000);
    } catch (err) {
      console.error('PDF export failed:', err);
      setPdfState('idle');
    }
  }, [fileId, filename, pdfState]);

  return (
    <header className="sticky top-0 z-50 bg-gray-950/80 backdrop-blur-xl border-b border-gray-800/60">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Logo */}
          <button
            onClick={onReset}
            className="flex items-center gap-3 group"
          >
            <div className="relative">
              <div className="absolute inset-0 bg-brand-500/20 rounded-lg blur-md group-hover:bg-brand-500/30 transition-all" />
              <div className="relative bg-gradient-to-br from-brand-500 to-blue-600 p-2 rounded-lg">
                <Shield className="w-5 h-5 text-white" />
              </div>
            </div>
            <div>
              <h1 className="text-lg font-bold text-white tracking-tight">
                SecLog<span className="text-brand-400">Analyzer</span>
              </h1>
            </div>
          </button>

          {/* Center — file info when in dashboard */}
          {view === 'dashboard' && filename && (
            <div className="hidden sm:flex items-center gap-2 px-4 py-1.5 bg-gray-900/60 rounded-full border border-gray-800/60">
              <div className="w-2 h-2 bg-emerald-400 rounded-full animate-pulse" />
              <span className="text-sm text-gray-400">
                Analyzing: <span className="text-gray-200 font-medium">{filename}</span>
              </span>
            </div>
          )}

          {/* Right side */}
          <div className="flex items-center gap-3">
            {view === 'dashboard' && (
              <>
                {/* Export PDF button */}
                <button
                  onClick={handleExportPDF}
                  disabled={pdfState === 'loading'}
                  className={`
                    flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg
                    transition-all duration-200 border
                    ${pdfState === 'done'
                      ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40'
                      : pdfState === 'loading'
                        ? 'bg-brand-500/20 text-brand-300 border-brand-500/40 cursor-wait'
                        : 'bg-gradient-to-r from-brand-600 to-blue-600 text-white border-transparent hover:from-brand-500 hover:to-blue-500 hover:shadow-lg hover:shadow-brand-500/20'
                    }
                  `}
                >
                  {pdfState === 'loading' ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : pdfState === 'done' ? (
                    <Check className="w-4 h-4" />
                  ) : (
                    <FileDown className="w-4 h-4" />
                  )}
                  <span className="hidden sm:inline">
                    {pdfState === 'loading' ? 'Generating...' : pdfState === 'done' ? 'Downloaded!' : 'Export PDF'}
                  </span>
                </button>

                {/* New Analysis button */}
                <button
                  onClick={onReset}
                  className="px-4 py-2 text-sm font-medium text-gray-300 bg-gray-800/60 
                             hover:bg-gray-800 border border-gray-700/60 rounded-lg 
                             transition-all duration-200 hover:border-gray-600"
                >
                  New Analysis
                </button>
              </>
            )}
            <a
              href="https://github.com/Hats41"
              target="_blank"
              rel="noopener noreferrer"
              className="p-2 text-gray-500 hover:text-gray-300 transition-colors"
            >
              <Github className="w-5 h-5" />
            </a>
          </div>
        </div>
      </div>
    </header>
  );
}

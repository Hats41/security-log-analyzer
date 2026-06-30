import { useState, useCallback, useRef } from 'react';
import { Upload, FileText, AlertCircle, CheckCircle2, Loader2 } from 'lucide-react';
import { useUpload } from '../../hooks/useUpload';
import type { UploadResponse } from '../../types';

interface UploadZoneProps {
  onUploadComplete: (result: UploadResponse) => void;
}

export default function UploadZone({ onUploadComplete }: UploadZoneProps) {
  const { upload, isUploading, progress, error, reset } = useUpload();
  const [isDragActive, setIsDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleFile = useCallback(async (file: File) => {
    setSelectedFile(file);
    try {
      const result = await upload(file);
      setTimeout(() => onUploadComplete(result), 500);
    } catch {
      // error is handled by the hook
    }
  }, [upload, onUploadComplete]);

  const onDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragActive(false);
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  }, [handleFile]);

  const onDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragActive(true);
  }, []);

  const onDragLeave = useCallback(() => setIsDragActive(false), []);

  const onFileSelect = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) handleFile(file);
  }, [handleFile]);

  return (
    <div className="min-h-[calc(100vh-4rem)] flex items-center justify-center p-4">
      <div className="w-full max-w-2xl animate-fade-in">
        {/* Title */}
        <div className="text-center mb-10">
          <h2 className="text-4xl sm:text-5xl font-extrabold text-white mb-4 tracking-tight">
            Analyze Your{' '}
            <span className="bg-gradient-to-r from-brand-400 via-blue-400 to-cyan-400 bg-clip-text text-transparent">
              Security Logs
            </span>
          </h2>
          <p className="text-lg text-gray-400 max-w-lg mx-auto">
            Upload an Apache Combined log file and get instant security
            insights — brute force detection, threat analysis, and more.
          </p>
        </div>

        {/* Drop Zone */}
        <div
          onDrop={onDrop}
          onDragOver={onDragOver}
          onDragLeave={onDragLeave}
          onClick={() => fileInputRef.current?.click()}
          className={`
            relative cursor-pointer rounded-2xl border-2 border-dashed p-12
            transition-all duration-300 group
            ${isDragActive
              ? 'border-brand-400 bg-brand-500/10 drop-zone-active'
              : 'border-gray-700 hover:border-gray-600 bg-gray-900/40 hover:bg-gray-900/60'
            }
            ${error ? 'border-red-500/50' : ''}
          `}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt,.csv"
            onChange={onFileSelect}
            className="hidden"
            id="file-upload"
          />

          <div className="flex flex-col items-center gap-5">
            {/* Icon */}
            <div className={`
              p-4 rounded-2xl transition-all duration-300
              ${isUploading
                ? 'bg-brand-500/20'
                : isDragActive
                  ? 'bg-brand-500/20 scale-110'
                  : 'bg-gray-800 group-hover:bg-gray-700'
              }
            `}>
              {isUploading ? (
                <Loader2 className="w-10 h-10 text-brand-400 animate-spin" />
              ) : progress === 100 ? (
                <CheckCircle2 className="w-10 h-10 text-emerald-400" />
              ) : (
                <Upload className="w-10 h-10 text-gray-400 group-hover:text-brand-400 transition-colors" />
              )}
            </div>

            {/* Text */}
            {isUploading ? (
              <div className="text-center">
                <p className="text-lg font-semibold text-white mb-2">Processing...</p>
                <div className="w-64 h-2 bg-gray-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-gradient-to-r from-brand-500 to-blue-500 rounded-full transition-all duration-500"
                    style={{ width: `${progress}%` }}
                  />
                </div>
                <p className="text-sm text-gray-500 mt-2">
                  {progress < 50 ? 'Uploading file...' : 'Analyzing security patterns...'}
                </p>
              </div>
            ) : progress === 100 ? (
              <p className="text-lg font-semibold text-emerald-400">Analysis complete!</p>
            ) : (
              <div className="text-center">
                <p className="text-lg font-semibold text-white mb-1">
                  {isDragActive ? 'Drop your file here' : 'Drop a log file or click to browse'}
                </p>
                <p className="text-sm text-gray-500">
                  Supports .log, .txt, .csv — Apache Combined format — max 50MB
                </p>
              </div>
            )}

            {/* Selected file indicator */}
            {selectedFile && !isUploading && progress !== 100 && (
              <div className="flex items-center gap-2 px-4 py-2 bg-gray-800/60 rounded-lg">
                <FileText className="w-4 h-4 text-brand-400" />
                <span className="text-sm text-gray-300">{selectedFile.name}</span>
                <span className="text-xs text-gray-500">
                  ({(selectedFile.size / 1024).toFixed(1)} KB)
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Error */}
        {error && (
          <div className="mt-4 flex items-center gap-3 px-4 py-3 bg-red-500/10 border border-red-500/30 rounded-xl animate-slide-down">
            <AlertCircle className="w-5 h-5 text-red-400 flex-shrink-0" />
            <p className="text-sm text-red-300">{error}</p>
            <button
              onClick={reset}
              className="ml-auto text-xs text-red-400 hover:text-red-300 underline"
            >
              Try again
            </button>
          </div>
        )}

        {/* Format hint */}
        <div className="mt-8 p-4 glass-card">
          <p className="text-xs font-medium text-gray-500 uppercase tracking-wider mb-2">
            Expected format — Apache Combined
          </p>
          <code className="block text-xs text-gray-400 font-mono leading-relaxed overflow-x-auto">
            192.168.1.15 - jsmith [27/Jun/2026:14:23:45 -0500] "POST /api/login HTTP/1.1" 200 342 "https://app.example.com/login" "Mozilla/5.0 ..."
          </code>
        </div>
      </div>
    </div>
  );
}

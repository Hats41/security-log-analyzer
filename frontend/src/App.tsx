import { useState, useCallback } from 'react';
import Header from './components/Layout/Header';
import UploadZone from './components/Upload/UploadZone';
import DashboardPage from './components/Dashboard/DashboardPage';
import { useDashboard } from './hooks/useDashboard';
import type { AppView, UploadResponse } from './types';

export default function App() {
  const [view, setView] = useState<AppView>('upload');
  const [fileId, setFileId] = useState<string | null>(null);
  const [filename, setFilename] = useState<string>('');

  const { data, isLoading, error } = useDashboard(fileId);

  const handleUploadComplete = useCallback((result: UploadResponse) => {
    setFileId(result.file_id);
    setFilename(result.filename);
    setView('dashboard');
  }, []);

  const handleReset = useCallback(() => {
    setView('upload');
    setFileId(null);
    setFilename('');
  }, []);

  return (
    <div className="min-h-screen bg-gray-950">
      {/* Background gradient */}
      <div className="fixed inset-0 pointer-events-none">
        <div className="absolute top-0 left-1/4 w-96 h-96 bg-brand-500/5 rounded-full blur-3xl" />
        <div className="absolute bottom-0 right-1/4 w-96 h-96 bg-blue-500/5 rounded-full blur-3xl" />
      </div>

      <div className="relative z-10">
        <Header view={view} filename={filename} fileId={fileId} onReset={handleReset} />

        <main>
          {view === 'upload' ? (
            <UploadZone onUploadComplete={handleUploadComplete} />
          ) : (
            <DashboardPage data={data} isLoading={isLoading} error={error} />
          )}
        </main>
      </div>
    </div>
  );
}

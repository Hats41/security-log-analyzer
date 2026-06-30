import { useState, useCallback } from 'react';
import type { UploadResponse } from '../types';
import { uploadLogFile } from '../services/api';

interface UseUploadReturn {
  upload: (file: File) => Promise<UploadResponse>;
  isUploading: boolean;
  progress: number;
  error: string | null;
  reset: () => void;
}

export function useUpload(): UseUploadReturn {
  const [isUploading, setIsUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const reset = useCallback(() => {
    setIsUploading(false);
    setProgress(0);
    setError(null);
  }, []);

  const upload = useCallback(async (file: File): Promise<UploadResponse> => {
    setIsUploading(true);
    setProgress(0);
    setError(null);

    try {
      // Simulate progress stages (upload is fast for small files)
      setProgress(20);
      await new Promise(r => setTimeout(r, 200));
      setProgress(50);

      const result = await uploadLogFile(file);

      setProgress(100);
      await new Promise(r => setTimeout(r, 300));

      return result;
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Upload failed';
      setError(message);
      throw err;
    } finally {
      setIsUploading(false);
    }
  }, []);

  return { upload, isUploading, progress, error, reset };
}

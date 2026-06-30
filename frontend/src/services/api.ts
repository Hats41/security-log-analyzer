/**
 * API Client
 *
 * Thin wrapper around fetch for communicating with the FastAPI backend.
 * Uses the Vite proxy in dev (/api → localhost:8000) so no CORS issues
 * during development. In production, requests go through nginx.
 */

import type { DashboardResponse, UploadResponse } from '../types';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'ApiError';
  }
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      message = body.detail || message;
    } catch { /* ignore parse errors */ }
    throw new ApiError(res.status, message);
  }
  return res.json() as Promise<T>;
}

export async function uploadLogFile(file: File): Promise<UploadResponse> {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/api/upload`, {
    method: 'POST',
    body: formData,
  });

  return handleResponse<UploadResponse>(res);
}

export async function getDashboard(fileId: string): Promise<DashboardResponse> {
  const res = await fetch(`${API_BASE}/api/dashboard/${fileId}`);
  return handleResponse<DashboardResponse>(res);
}

export async function getHealthCheck(): Promise<{ status: string }> {
  const res = await fetch(`${API_BASE}/api/health`);
  return handleResponse<{ status: string }>(res);
}

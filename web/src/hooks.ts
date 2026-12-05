import { useCallback, useEffect, useState } from 'react'
import { ApiError } from './api'
import { useAuth } from './auth'

export interface Loaded<T> {
  data: T | null
  error: ApiError | null
  loading: boolean
  reload: () => void
}

/** Runs `fn` on mount and whenever `key` changes; 401 sends the user to login. */
export function useLoad<T>(fn: () => Promise<T>, key: string): Loaded<T> {
  const { expire } = useAuth()
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const [loading, setLoading] = useState(true)
  const [tick, setTick] = useState(0)

  const run = useCallback(fn, [key])

  useEffect(() => {
    let live = true
    setLoading(true)
    run()
      .then((d) => {
        if (!live) return
        setData(d)
        setError(null)
      })
      .catch((e: unknown) => {
        if (!live) return
        const err = e instanceof ApiError ? e : new ApiError(0, 'Unexpected error.')
        if (err.status === 401) expire()
        setError(err)
      })
      .finally(() => live && setLoading(false))
    return () => {
      live = false
    }
  }, [run, tick, expire])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { data, error, loading, reload }
}

export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} - Gateway reviewer`
  }, [title])
}

export function formatTime(iso: string | null): string {
  if (!iso) return '-'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

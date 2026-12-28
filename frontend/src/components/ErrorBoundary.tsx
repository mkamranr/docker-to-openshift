/**
 * Catches rendering errors in a page so a UI bug shows a message instead of a blank screen.
 * The session token lives in memory only, so a blank page that the user reloads looks like a logout;
 * with this boundary the user stays signed in and can retry or navigate away.
 */
import { Component, ErrorInfo, ReactNode } from "react";

interface Props { children: ReactNode; resetKey?: string }
interface State { error: Error | null }

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("UI error", error, info.componentStack);
  }

  componentDidUpdate(prev: Props) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div role="alert" className="rounded-xl border border-red-200 bg-red-50 p-5 text-sm text-red-900">
        <div className="text-base font-semibold">This view failed to display</div>
        <p className="mt-1">You are still signed in. Please report this message (the browser console, F12, has details):</p>
        <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded-md bg-white p-2 font-mono text-xs ring-1 ring-red-200">
          {error.name}: {error.message}
        </pre>
        <button type="button" onClick={() => this.setState({ error: null })}
          className="mt-3 rounded-md bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700">
          Try again
        </button>
      </div>
    );
  }
}

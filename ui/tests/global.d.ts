export {};

declare global {
  interface Window {
    __foraTest: {
      clearBoards: () => void;
      boardNames: () => [string, boolean][];
      notify: (title: string, body: string) => void;
    };
    __notifications: Array<{
      title: string;
      body?: string;
      tag?: string;
      instance: { onclick: (() => void) | null };
    }>;
  }
}

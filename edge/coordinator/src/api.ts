/** The part of the coordinator that the public entry may use. */
export interface Route {
  /** The node that holds a valid lease, if any. */
  owner: string | null;
  epoch: number;
  /** Other nodes that recently proved they can decrypt the head. */
  standbys: string[];
}

export interface EntryApi {
  route(): Promise<Route>;
  evict(epoch: number, reachable: string[]): Promise<{ ok: boolean; error?: string }>;
}

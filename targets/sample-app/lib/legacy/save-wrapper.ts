declare function write(): Promise<void>;

export async function save(): Promise<void> {
  try {
    await write();
  } catch (err) {
    throw err;
  }
}

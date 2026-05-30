import app from "./src/app.js";
import conectDb from "./src/config/database.js";

conectDb();
app.listen(3000, () => {
  console.log("Server is running on port 3000");
});

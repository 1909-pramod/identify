package main

import (
	"identify/database"
	"identify/middleware"
	"identify/models"

	"github.com/gin-gonic/gin"
)

func main() {
	database.Connect()

	database.DB.AutoMigrate(&models.Identity{}, &models.Credential{})

	r := gin.Default()
	r.Use(middleware.AuthMiddleware())

	r.GET("/me", func(c *gin.Context) {
		identity, _ := c.Get("identity")
		c.JSON(200, identity)
	})

	r.Run(":8080")
}
